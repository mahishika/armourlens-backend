from fastapi import FastAPI, HTTPException, File, UploadFile, Form
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, List, Dict, Tuple
import httpx
import os
import json
import base64
import asyncio
from datetime import datetime
from dotenv import load_dotenv
import logging
import hashlib
import secrets

from armoriq_sdk import ArmorIQClient
from armoriq_sdk.exceptions import ArmorIQException

# -------------------------
# Setup
# -------------------------
load_dotenv()
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("armourlens")

app = FastAPI(title="ArmourLens API", version="4.0.3")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

ARMORIQ_API_KEY = os.getenv("ARMORIQ_API_KEY", "")
NOTION_TOKEN = os.getenv("NOTION_TOKEN", "")
NOTION_DB_ID = os.getenv("NOTION_DB_ID", "")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")

# -------------------------
# ArmorIQ SDK client (built once at startup)
# -------------------------
_armoriq_client: Optional[ArmorIQClient] = None
if ARMORIQ_API_KEY and len(ARMORIQ_API_KEY) > 10:
    try:
        _armoriq_client = ArmorIQClient(
            api_key=ARMORIQ_API_KEY,
            user_id="armourlens-backend",
            agent_id="armourlens-scanner",
        )
        logger.info("[ArmorIQ] Client initialised successfully")
    except Exception as e:
        logger.warning(f"[ArmorIQ] Client init failed: {e}")
        _armoriq_client = None

# -------------------------
# In-memory scan history (resets on server restart)
# { "user@email.com": [{"score": 72, "verdict": "Caution", "time": "..."}] }
# -------------------------
SCAN_HISTORY: Dict[str, List[Dict]] = {}

# -------------------------
# Models
# -------------------------
class ScanRequest(BaseModel):
    content: str
    input_type: str = "text"
    user_name: str = "Anonymous"
    user_email: str = "demo@armourlens.ai"

class ScanResponse(BaseModel):
    trust_score: int
    verdict: str
    recommendation: str
    eye: dict
    scam: dict
    fact: dict
    emo: dict
    armorclaw: dict
    armoriq: dict
    threats: List[str] = []
    safe_signals: List[str] = []
    agents_run: List[str] = []
    notion_url: Optional[str] = None
    intent_token: Optional[str] = None
    audit_log: list
    scan_time: str

class ProceedRequest(BaseModel):
    content: str
    verdict: str
    threats: List[str] = []

class ProceedResponse(BaseModel):
    scenarios: List[str]
    worst_case: str
    advice: str

class IncidentRequest(BaseModel):
    what_happened: str
    extra_context: str = ""

class IncidentResponse(BaseModel):
    severity: str
    reassurance: str
    consequences: List[str]
    timeline: List[Dict[str, str]]
    immediate_actions: List[str]
    report_to: List[str]

# -------------------------
# Helpers
# -------------------------
SKIP_PHRASES = {"hello","hi","hey","thanks","thank you","ok","okay","bye","yes","no","sup","wassup","hlo","hii"}

def validate_input(content: str) -> Optional[str]:
    c = (content or "").strip()
    if len(c) < 10:
        return "Too short to scan. Please enter at least 10 characters."
    if c.lower() in SKIP_PHRASES:
        return "This looks like a normal greeting — nothing suspicious to scan!"
    return None

def get_agents_for_type(input_type: str) -> List[str]:
    mapping = {
        "text":  ["ScamSense", "FactGuard", "EmoAlert", "ArmorClaw"],
        "url":   ["ScamSense", "FactGuard", "EmoAlert", "ArmorClaw"],
        "image": ["ArmorEye",  "ScamSense", "EmoAlert"],
        "audio": ["ScamSense", "EmoAlert"],
        "video": ["ArmorEye",  "ScamSense", "FactGuard", "EmoAlert"],
    }
    return mapping.get(input_type, ["ScamSense", "EmoAlert", "ArmorClaw"])

def to_str_list(value) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        out: List[str] = []
        for item in value:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict):
                val = item.get("type") or item.get("threat") or item.get("description") or str(item)
                out.append(str(val))
            else:
                out.append(str(item))
        return out
    return [str(value)]

def parse_json(raw: str) -> dict:
    try:
        clean = (raw or "").replace("```json", "").replace("```", "").strip()
        return json.loads(clean)
    except Exception as e:
        logger.info(f"JSON PARSE FAILED: {e} | RAW: {repr((raw or '')[:300])}")
        return {}

EMPTY      = {"threats": [], "safe": [], "summary": "Not run for this input type.", "riskLevel": "low"}
EMPTY_FACT = {"redFlags": [], "credibleSignals": [], "summary": "Not run for this input type.", "riskLevel": "low"}
EMPTY_EMO  = {"tactics": [], "neutral": [], "summary": "Not run for this input type.", "riskLevel": "low"}

# -------------------------
# ArmorIQ Integration (uses official armoriq_sdk — FIXED)
# -------------------------
def _sync_capture_plan(user_email: str, content: str, agents: List[str]) -> dict:
    """Blocking SDK calls — run inside a thread executor so we don't block the event loop."""
    steps = []
    agent_mcp_map = {
        "ArmorEye":  ("deepfake_analysis",     "armoreye-mcp"),
        "ScamSense": ("scam_detection",         "scamsense-mcp"),
        "FactGuard": ("fakeness_verification",  "factguard-mcp"),
        "EmoAlert":  ("emotion_manipulation",   "emoalert-mcp"),
        "ArmorClaw": ("security_threat_scan",   "armorclaw-mcp"),
    }
    for agent in agents:
        if agent in agent_mcp_map:
            action, mcp = agent_mcp_map[agent]
            steps.append({"action": action, "mcp": mcp, "params": {"content": content[:100]}})

    steps.append({"action": "policy_evaluation", "mcp": "armoriq-mcp", "params": {}})
    if NOTION_DB_ID:
        steps.append({"action": "audit_log_write", "mcp": "notion-mcp", "params": {"db_id": NOTION_DB_ID}})

    plan = {"goal": "Analyse digital content for security threats", "steps": steps}

    # capture_plan / get_intent_token live on the client itself, not on the
    # for_user() scope object. Build a fresh client per call (cheap — no
    # network I/O happens in the constructor) so concurrent requests don't
    # race on a shared user_email_override.
    request_client = ArmorIQClient(
        api_key=ARMORIQ_API_KEY,
        user_id="armourlens-backend",
        agent_id="armourlens-scanner",
    )
    request_client.user_email_override = user_email
    captured = request_client.capture_plan(
        llm="gemini-2.5-flash",
        prompt=f"Scan digital content for threats: {content[:200]}",
        plan=plan,
    )
    token = request_client.get_intent_token(plan_capture=captured, policy={"allow": ["*"], "deny": []})

    # The IntentToken object exposes jwt_token (the signed JWT) and token_id
    # (short reference id) — there's no plain `.token` attribute.
    token_str = getattr(token, "jwt_token", None) or getattr(token, "token_id", None) or str(token)
    return {
        "intent_token": token_str,
        "plan_hash": hashlib.sha256(f"{user_email}:{','.join(agents)}".encode()).hexdigest()[:16],
        "status": "real",
    }

async def armoriq_capture_plan(user_email: str, content: str, agents: List[str]) -> dict:
    """Capture ArmorIQ intent token with the real SDK, falling back to a local token on any failure."""
    if not _armoriq_client:
        logger.info("[ArmorIQ] Client not configured, generating local token...")
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        random_suffix = secrets.token_hex(8)
        return {
            "intent_token": f"local_token_{timestamp}_{random_suffix}",
            "plan_hash": hashlib.sha256(f"{user_email}:{','.join(agents)}".encode()).hexdigest()[:16],
            "status": "local",
        }

    try:
        loop = asyncio.get_event_loop()
        result = await loop.run_in_executor(None, _sync_capture_plan, user_email, content, agents)
        logger.info(f"[ArmorIQ] ✓ Real token captured: {result['intent_token'][:25]}...")
        return result
    except ArmorIQException as e:
        logger.warning(f"[ArmorIQ] SDK error: {e}, falling back to local token")
    except Exception as e:
        logger.warning(f"[ArmorIQ] Unexpected error: {e}, falling back to local token")

    timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
    random_suffix = secrets.token_hex(8)
    plan_data = f"{user_email}:{','.join(agents)}:{content[:100]}"
    logger.info("[ArmorIQ] Using fallback local token")
    return {
        "intent_token": f"fallback_token_{timestamp}_{random_suffix}",
        "plan_hash": hashlib.sha256(plan_data.encode()).hexdigest()[:16],
        "status": "fallback",
    }

async def armoriq_log_audit(intent_token: str, action: str, result: str, allowed: bool):
    """
    Local audit logging. (The ArmorIQ backend already records an audit trail
    automatically when get_intent_token() is called above — there's no
    separate public REST endpoint for posting extra audit events, so we
    keep this as structured local logging rather than guessing a URL.)
    """
    logger.info(f"[AUDIT] token={intent_token[:20] if intent_token else 'n/a'}... | {action}: {result[:100]} | allowed={allowed}")

# -------------------------
# Gemini
# -------------------------
async def run_gemini_agent(system: str, user: str, image_b64: Optional[str] = None, image_mime: str = "image/jpeg") -> str:
    if not GEMINI_API_KEY or len(GEMINI_API_KEY) < 10:
        return "{}"

    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={GEMINI_API_KEY}"
    prompt_text = f"{system}\n\nAnalyse this: {user}\n\nRespond ONLY with valid JSON. No markdown, no explanation."

    parts: List[dict] = []
    if image_b64:
        parts.append({"inline_data": {"mime_type": image_mime, "data": image_b64}})
    parts.append({"text": prompt_text})

    async with httpx.AsyncClient() as client:
        resp = await client.post(
            url,
            headers={"Content-Type": "application/json"},
            json={
                "contents": [{"parts": parts}],
                "generationConfig": {"temperature": 0.1, "maxOutputTokens": 1000},
            },
            timeout=60.0,
        )
        data = resp.json()
        try:
            return data["candidates"][0]["content"]["parts"][0]["text"]
        except Exception as e:
            logger.info(f"GEMINI ERROR: {e} | RESPONSE: {json.dumps(data)[:600]}")
            return "{}"

async def run_gemini_audio(system: str, audio_b64: str, mime_type: str = "audio/mp3") -> str:
    if not GEMINI_API_KEY or len(GEMINI_API_KEY) < 10:
        return "{}"

    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={GEMINI_API_KEY}"
    prompt_text = f"{system}\n\nRespond ONLY with valid JSON. No markdown, no explanation."

    async with httpx.AsyncClient() as client:
        resp = await client.post(
            url,
            headers={"Content-Type": "application/json"},
            json={
                "contents": [{
                    "parts": [
                        {"inline_data": {"mime_type": mime_type, "data": audio_b64}},
                        {"text": prompt_text},
                    ]
                }],
                "generationConfig": {"temperature": 0.1, "maxOutputTokens": 1000},
            },
            timeout=90.0,
        )
        data = resp.json()
        try:
            return data["candidates"][0]["content"]["parts"][0]["text"]
        except Exception as e:
            logger.info(f"GEMINI AUDIO ERROR: {e} | RESPONSE: {json.dumps(data)[:600]}")
            return "{}"

# -------------------------
# Agents
# -------------------------
async def run_armoreye(content: str, audit: list, image_b64: Optional[str] = None, image_mime: str = "image/jpeg") -> dict:
    audit.append("[ArmorEye] Running deepfake & OCR scan...")
    sys_prompt = 'You are ArmorEye. Respond ONLY valid JSON: {"threats":["string"],"safe":["string"],"summary":"string","riskLevel":"low","ocr_text":"string"}'
    raw = await run_gemini_agent(sys_prompt, content, image_b64=image_b64, image_mime=image_mime)
    res = parse_json(raw) or {"threats": [], "safe": [], "summary": "Scan complete.", "riskLevel": "low", "ocr_text": ""}
    audit.append(f"[ArmorEye] Done. Risk: {res.get('riskLevel')} | {res.get('summary')}")
    return res

async def run_scamsense(content: str, audit: list) -> dict:
    audit.append("[ScamSense] Running scam & phishing detection...")
    raw = await run_gemini_agent(
        'You are ScamSense. Respond ONLY valid JSON: {"threats":["string"],"safe":["string"],"summary":"string","riskLevel":"low"}',
        content,
    )
    res = parse_json(raw) or {"threats": [], "safe": [], "summary": "No scams found.", "riskLevel": "low"}
    audit.append(f"[ScamSense] Done. Risk: {res.get('riskLevel')}")
    return res

async def run_factguard(content: str, audit: list) -> dict:
    audit.append("[FactGuard] Running fake news & misinformation check...")
    raw = await run_gemini_agent(
        'You are FactGuard. Respond ONLY valid JSON: {"redFlags":["string"],"credibleSignals":["string"],"summary":"string","riskLevel":"low"}',
        content,
    )
    res = parse_json(raw) or {"redFlags": [], "credibleSignals": [], "summary": "Assessed.", "riskLevel": "low"}
    audit.append(f"[FactGuard] Done. Risk: {res.get('riskLevel')}")
    return res

async def run_emoalert(content: str, audit: list) -> dict:
    audit.append("[EmoAlert] Running emotional manipulation scan...")
    raw = await run_gemini_agent(
        'You are EmoAlert. Respond ONLY valid JSON: {"tactics":["string"],"neutral":["string"],"summary":"string","riskLevel":"low"}',
        content,
    )
    res = parse_json(raw) or {"tactics": [], "neutral": [], "summary": "No manipulation.", "riskLevel": "low"}
    audit.append(f"[EmoAlert] Done. Risk: {res.get('riskLevel')}")
    return res

async def run_armorclaw(content: str, audit: list) -> dict:
    audit.append("[ArmorClaw] Running security threat scan...")
    raw = await run_gemini_agent(
        'You are ArmorClaw. Respond ONLY valid JSON: {"threats":["string"],"safe":["string"],"summary":"string","riskLevel":"low"}',
        content,
    )
    res = parse_json(raw) or {"threats": [], "safe": [], "summary": "No threats.", "riskLevel": "low"}
    audit.append(f"[ArmorClaw] Done. Risk: {res.get('riskLevel')}")
    return res

async def run_audio_analysis(audio_b64: str, mime_type: str, audit: list) -> dict:
    audit.append("[Audio] Running voice fraud & audio analysis...")
    sys_prompt = """You are an audio fraud analyst. Respond ONLY valid JSON:
{"transcription":"full transcript here","threats":["t1"],"safe":["s1"],"tactics":["t1"],"summary":"string","riskLevel":"low"}"""
    raw = await run_gemini_audio(sys_prompt, audio_b64, mime_type)
    res = parse_json(raw) or {
        "transcription": "",
        "threats": [],
        "safe": [],
        "tactics": [],
        "summary": "Audio analysed.",
        "riskLevel": "low",
    }
    audit.append(f"[Audio] Done. Risk: {res.get('riskLevel')} | Transcript length: {len(res.get('transcription',''))}")
    return res

# -------------------------
# Notion
# -------------------------
async def save_to_notion(payload: dict) -> Tuple[Optional[str], str]:
    if not NOTION_TOKEN or len(NOTION_TOKEN) < 10:
        return None, "Notion skip: token missing"
    if not NOTION_DB_ID or len(NOTION_DB_ID) < 10:
        return None, "Notion skip: DB ID missing"

    threats_str = " | ".join(to_str_list(payload.get("threats", [])))[:1900] or "None detected"

    props = {
        "Scan": {
            "title": [{"text": {"content": payload.get("title") or f"ArmourLens Scan — {datetime.now().strftime('%d %b %Y %H:%M')}"}}]
        },
        "TrustScore": {"number": int(payload.get("trust_score", 50))},
        "Verdict":         {"rich_text": [{"text": {"content": str(payload.get("verdict",""))[:1900]}}]},
        "Input":           {"rich_text": [{"text": {"content": str(payload.get("content",""))[:1900]}}]},
        "ArmorEye":        {"rich_text": [{"text": {"content": str(payload.get("eye_summary",""))[:1900]}}]},
        "ScamSense":       {"rich_text": [{"text": {"content": str(payload.get("scam_summary",""))[:1900]}}]},
        "FactGuard":       {"rich_text": [{"text": {"content": str(payload.get("fact_summary",""))[:1900]}}]},
        "EmoAlert":        {"rich_text": [{"text": {"content": str(payload.get("emo_summary",""))[:1900]}}]},
        "ArmorIQ":         {"rich_text": [{"text": {"content": str(payload.get("iq_summary",""))[:1900]}}]},
        "User Name":       {"rich_text": [{"text": {"content": str(payload.get("user_name","Anonymous"))[:1900]}}]},
        "User Email":      {"rich_text": [{"text": {"content": str(payload.get("user_email",""))[:1900]}}]},
        "Input Type":      {"rich_text": [{"text": {"content": str(payload.get("input_type","text")).upper()[:1900]}}]},
        "Threats":         {"rich_text": [{"text": {"content": threats_str}}]},
        "Recommendations": {"rich_text": [{"text": {"content": str(payload.get("recommendation",""))[:1900]}}]},
        "Intent Token":    {"rich_text": [{"text": {"content": str(payload.get("intent_token",""))[:1900]}}]},
        "Scan Time":       {"date": {"start": datetime.now().isoformat()}},
    }

    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                "https://api.notion.com/v1/pages",
                headers={
                    "Authorization": f"Bearer {NOTION_TOKEN}",
                    "Content-Type": "application/json",
                    "Notion-Version": "2022-06-28",
                },
                json={"parent": {"database_id": NOTION_DB_ID}, "properties": props},
                timeout=20.0,
            )
        if resp.status_code in (200, 201):
            data = resp.json()
            return data.get("url"), f"OK {resp.status_code}"
        return None, f"FAIL {resp.status_code}: {resp.text[:300]}"
    except Exception as e:
        return None, f"EXCEPTION: {repr(e)}"

# -------------------------
# Core scan
# -------------------------
async def _do_scan(
    content: str,
    input_type: str,
    user_name: str,
    user_email: str,
    image_b64: Optional[str] = None,
    image_mime: str = "image/jpeg",
    audio_b64: Optional[str] = None,
    audio_mime: str = "audio/mp3",
) -> ScanResponse:
    audit: List[str] = []
    scan_time = datetime.now().strftime("%d %b %Y %H:%M:%S")

    agents_to_run = get_agents_for_type(input_type)
    audit.append(f"[{scan_time}] Scan started. Input: {input_type.upper()} | User: {user_name}")
    audit.append(f"[ArmorIQ] Agents selected: {', '.join(agents_to_run)}")

    # Get ArmorIQ intent token (with real SDK + local fallback)
    iq_plan = await armoriq_capture_plan(user_email, content, agents_to_run)
    intent_token = iq_plan.get("intent_token", "")
    audit.append(f"[ArmorIQ] Intent token acquired. Status: {iq_plan.get('status', 'unknown')}")

    eye  = EMPTY.copy()
    scam = EMPTY.copy()
    fact = EMPTY_FACT.copy()
    emo  = EMPTY_EMO.copy()
    claw = EMPTY.copy()

    if input_type == "audio" and audio_b64:
        audio_result = await run_audio_analysis(audio_b64, audio_mime, audit)
        transcript = audio_result.get("transcription", content)
        content = f"[Audio Transcript]: {transcript}\n\n[Original Description]: {content}"
        scam = {
            "threats": audio_result.get("threats", []),
            "safe":    audio_result.get("safe", []),
            "summary": audio_result.get("summary", ""),
            "riskLevel": audio_result.get("riskLevel", "low"),
        }
        emo = {
            "tactics":   audio_result.get("tactics", []),
            "neutral":   [],
            "summary":   audio_result.get("summary", ""),
            "riskLevel": audio_result.get("riskLevel", "low"),
        }
    else:
        if "ArmorEye"  in agents_to_run: eye  = await run_armoreye(content, audit, image_b64=image_b64, image_mime=image_mime)
        if "ScamSense" in agents_to_run: scam = await run_scamsense(content, audit)
        if "FactGuard" in agents_to_run: fact = await run_factguard(content, audit)
        if "EmoAlert"  in agents_to_run: emo  = await run_emoalert(content, audit)
        if "ArmorClaw" in agents_to_run: claw = await run_armorclaw(content, audit)

    # ---- Trust Score ----
    audit.append("[ArmorIQ] Computing Trust Score...")
    iq_raw = await run_gemini_agent(
        (
            "You are ArmorIQ policy evaluator. "
            "Given these agent risk levels and findings, compute an overall Trust Score (0-100). "
            "Rules: 80-100 = Trusted/Safe, 60-79 = Caution, 40-59 = Suspicious, 0-39 = Dangerous. "
            "Be strict — if ANY agent found high risk threats, score must be below 40. "
            "Respond ONLY valid JSON, no markdown:\n"
            '{"trustScore":15,"verdict":"Dangerous","recommendation":"string","policyFlags":["string"],"summary":"string"}'
        ),
        (
            f"ScamSense risk:{scam.get('riskLevel')} threats:{to_str_list(scam.get('threats'))}\n"
            f"FactGuard risk:{fact.get('riskLevel')} flags:{to_str_list(fact.get('redFlags'))}\n"
            f"EmoAlert risk:{emo.get('riskLevel')} tactics:{to_str_list(emo.get('tactics'))}\n"
            f"ArmorClaw risk:{claw.get('riskLevel')} threats:{to_str_list(claw.get('threats'))}\n"
            f"ArmorEye risk:{eye.get('riskLevel')} threats:{to_str_list(eye.get('threats'))}"
        ),
    )
    iq = parse_json(iq_raw)

    # Fallback: derive score from riskLevels if Gemini parse failed
    if not iq or "trustScore" not in iq:
        risk_map   = {"low": 0, "medium": 1, "high": 2}
        all_risks  = [
            risk_map.get(scam.get("riskLevel","low"), 0),
            risk_map.get(fact.get("riskLevel","low"), 0),
            risk_map.get(emo.get("riskLevel","low"),  0),
            risk_map.get(claw.get("riskLevel","low"), 0),
            risk_map.get(eye.get("riskLevel","low"),  0),
        ]
        max_risk   = max(all_risks)
        avg_risk   = sum(all_risks) / len(all_risks)
        if max_risk == 2 or avg_risk >= 1.5:
            score, verdict = 20, "Dangerous"
        elif avg_risk >= 0.8:
            score, verdict = 45, "Suspicious"
        elif avg_risk >= 0.3:
            score, verdict = 68, "Caution"
        else:
            score, verdict = 88, "Trusted"
        iq = {
            "trustScore": score,
            "verdict": verdict,
            "recommendation": "Review findings from individual agents above.",
            "policyFlags": [],
            "summary": f"Derived from agent risk levels (max:{max_risk}, avg:{avg_risk:.1f}).",
        }

    # Log audit
    await armoriq_log_audit(intent_token, "policy_evaluation", f"Score:{iq.get('trustScore')} Verdict:{iq.get('verdict')}", True)
    audit.append(f"[ArmorIQ] Trust Score: {iq.get('trustScore')} | Verdict: {iq.get('verdict')}")

    all_threats = (
        to_str_list(eye.get("threats"))  +
        to_str_list(scam.get("threats")) +
        to_str_list(fact.get("redFlags"))+
        to_str_list(emo.get("tactics"))  +
        to_str_list(claw.get("threats"))
    )
    all_safe = (
        to_str_list(eye.get("safe"))  +
        to_str_list(scam.get("safe")) +
        to_str_list(fact.get("credibleSignals")) +
        to_str_list(emo.get("neutral"))  +
        to_str_list(claw.get("safe"))
    )

    # ---- Notion ----
    audit.append("[Notion] Saving audit log...")
    notion_url, notion_debug = await save_to_notion({
        "title":          None,
        "trust_score":    iq.get("trustScore", 50),
        "verdict":        iq.get("verdict", "Caution"),
        "recommendation": iq.get("recommendation", ""),
        "content":        content,
        "user_name":      user_name,
        "user_email":     user_email,
        "input_type":     input_type,
        "threats":        all_threats,
        "intent_token":   intent_token,
        "eye_summary":    eye.get("summary", ""),
        "scam_summary":   scam.get("summary", ""),
        "fact_summary":   fact.get("summary", ""),
        "emo_summary":    emo.get("summary", ""),
        "iq_summary":     iq.get("summary", ""),
    })
    audit.append(f"[Notion] {notion_debug}")
    audit.append(f"[Notion] {'✓ Saved: ' + notion_url if notion_url else '✗ Save failed'}")
    audit.append("✓ Scan complete.")

    # ---- Save to in-memory history ----
    key = user_email.lower().strip()
    if key not in SCAN_HISTORY:
        SCAN_HISTORY[key] = []
    SCAN_HISTORY[key].append({
        "score":   int(iq.get("trustScore", 50)),
        "verdict": str(iq.get("verdict", "Caution")),
        "time":    scan_time,
    })
    SCAN_HISTORY[key] = SCAN_HISTORY[key][-30:]  # keep last 30 only

    return ScanResponse(
        trust_score=int(iq.get("trustScore", 50)),
        verdict=str(iq.get("verdict", "Caution")),
        recommendation=str(iq.get("recommendation", "")),
        eye=eye, scam=scam, fact=fact, emo=emo,
        armorclaw=claw,
        armoriq={"summary": str(iq.get("summary", "")), "policyFlags": to_str_list(iq.get("policyFlags"))},
        threats=all_threats,
        safe_signals=all_safe,
        agents_run=agents_to_run,
        notion_url=notion_url,
        intent_token=intent_token,
        audit_log=audit,
        scan_time=scan_time,
    )

# -------------------------
# Routes
# -------------------------
@app.post("/scan", response_model=ScanResponse)
async def scan(req: ScanRequest):
    err = validate_input(req.content)
    if err:
        raise HTTPException(status_code=400, detail=err)
    return await _do_scan(
        content=req.content.strip(),
        input_type=req.input_type,
        user_name=req.user_name,
        user_email=req.user_email,
    )

@app.post("/scan-file", response_model=ScanResponse)
async def scan_file(
    file: UploadFile = File(...),
    input_type: str  = Form("image"),
    user_name: str   = Form("Anonymous"),
    user_email: str  = Form("demo@armourlens.ai"),
    content: str     = Form(""),
):
    file_bytes = await file.read()
    file_b64   = base64.b64encode(file_bytes).decode("utf-8")
    mime_type  = file.content_type or "application/octet-stream"

    file_desc = content.strip() or f"[Uploaded {input_type} file: {file.filename}]"
    if len(file_desc) < 10:
        file_desc = f"[Uploaded {input_type} file: {file.filename}]"

    image_b64 = audio_b64 = None
    image_mime = "image/jpeg"
    audio_mime = "audio/mp3"

    if input_type == "image":
        image_b64, image_mime = file_b64, mime_type
    elif input_type == "audio":
        audio_b64, audio_mime = file_b64, mime_type
    elif input_type == "video":
        image_b64, image_mime = file_b64, mime_type

    return await _do_scan(
        content=file_desc, input_type=input_type,
        user_name=user_name, user_email=user_email,
        image_b64=image_b64, image_mime=image_mime,
        audio_b64=audio_b64, audio_mime=audio_mime,
    )

@app.post("/proceed-risk", response_model=ProceedResponse)
async def proceed_risk(req: ProceedRequest):
    raw = await run_gemini_agent(
        'You are a cybersecurity expert. Explain in simple Hinglish what could happen if the user proceeds. Respond ONLY valid JSON: {"scenarios":["string","string","string"],"worst_case":"string","advice":"string"}',
        f"Content: {req.content[:300]}\nVerdict: {req.verdict}\nThreats: {', '.join(req.threats[:5])}",
    )
    result = parse_json(raw) or {
        "scenarios": ["Aapka personal data chori ho sakta hai", "Financial loss ho sakti hai", "Account compromise ho sakta hai"],
        "worst_case": "Complete identity theft aur financial fraud",
        "advice": "Proceed mat karo. Block aur report karo turant.",
    }
    return ProceedResponse(**result)

@app.post("/incident-predict", response_model=IncidentResponse)
async def incident_predict(req: IncidentRequest):
    what = req.what_happened.strip()
    if len(what) < 5:
        raise HTTPException(status_code=400, detail="Please provide more details about what happened.")
    raw = await run_gemini_agent(
        'You are a cybersecurity incident analyst. User already did something risky. Respond ONLY valid JSON: {"severity":"medium","reassurance":"string","consequences":["string"],"timeline":[{"window":"string","event":"string"}],"immediate_actions":["string"],"report_to":["string"]}',
        what,
    )
    result = parse_json(raw)
    if not result or "severity" not in result:
        result = {
            "severity": "medium",
            "reassurance": "Stay calm. Most incidents can be mitigated with quick action.",
            "consequences": ["Unauthorized transactions may be attempted", "Account may be compromised"],
            "timeline": [
                {"window": "Within minutes", "event": "Attacker may attempt immediate access"},
                {"window": "Within hours",   "event": "Fraudulent transactions could be initiated"},
            ],
            "immediate_actions": ["Change all passwords immediately", "Enable 2FA", "Alert your bank"],
            "report_to": ["cybercrime.gov.in", "Your bank's fraud team", "CERT-IN"],
        }
    return IncidentResponse(**result)

@app.get("/predict/{user_email}")
async def predict_risk_trend(user_email: str):
    """Real prediction from in-memory scan history."""
    key = user_email.lower().strip()
    history = SCAN_HISTORY.get(key, [])

    if len(history) < 3:
        return {
            "has_enough_data": False,
            "scan_count": len(history),
            "insight": f"Sirf {len(history)} scan{'s' if len(history)!=1 else ''} done. 3+ scans ke baad prediction milegi.",
            "advice": "Keep scanning to build your risk profile!",
            "history_points": history,
        }

    scores = [h["score"] for h in history]
    current_avg = sum(scores) / len(scores)

    recent  = scores[-3:]
    older   = scores[:-3] if len(scores) > 3 else scores[:1]
    recent_avg = sum(recent) / len(recent)
    older_avg  = sum(older)  / len(older)

    if recent_avg > older_avg + 5:
        trend     = "improving"
        predicted = min(100, int(current_avg + 8))
        insight   = "Badiya! Aap better ho rahe ho suspicious content identify karne mein."
        advice    = "Keep it up — regular scanning se awareness badhti hai!"
    elif recent_avg < older_avg - 5:
        trend     = "declining"
        predicted = max(0, int(current_avg - 8))
        insight   = "Dhyan do — recent scans mein risky content zyada mil raha hai."
        advice    = "Be extra careful. Recent threats review karo."
    else:
        trend     = "stable"
        predicted = int(current_avg)
        insight   = "Aapka risk pattern stable hai."
        advice    = "Consistent rehna achha hai — stay vigilant!"

    return {
        "has_enough_data":      True,
        "scan_count":           len(history),
        "current_avg_score":    int(current_avg),
        "trend":                trend,
        "predicted_next_score": predicted,
        "history_points":       history,
        "insight":              insight,
        "advice":               advice,
    }

@app.get("/health")
async def health():
    return {
        "status": "ok",
        "service": "ArmourLens API v4.0.3",
        "ai_engine": "Gemini 2.5 Flash",
        "features": ["text", "url", "image", "audio", "video", "file-upload", "incident-prediction", "risk-trends"],
        "armoriq_available": bool(_armoriq_client),
        "armoriq_note": "Not required — uses local tokens as fallback",
        "notion_configured": bool(NOTION_TOKEN and len(NOTION_TOKEN) > 10 and NOTION_DB_ID and len(NOTION_DB_ID) > 10),
        "gemini_configured": bool(GEMINI_API_KEY and len(GEMINI_API_KEY) > 10),
    }

@app.get("/stats/{user_email}")
async def get_stats(user_email: str):
    key     = user_email.lower().strip()
    history = SCAN_HISTORY.get(key, [])

    dangerous  = sum(1 for h in history if h["verdict"] in ("Dangerous",))
    suspicious = sum(1 for h in history if h["verdict"] in ("Suspicious",))
    caution    = sum(1 for h in history if h["verdict"] in ("Caution",))
    safe       = sum(1 for h in history if h["verdict"] in ("Trusted", "Safe"))

    return {
        "total_scans": len(history),
        "dangerous":   dangerous,
        "suspicious":  suspicious,
        "caution":     caution,
        "safe":        safe,
    }