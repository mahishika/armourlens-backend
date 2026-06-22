# ArmourLens Backend

AI-powered Digital Trust Agent that scans content (text or URLs) through a multi-agent pipeline to detect scams, misinformation, malware links, and emotional manipulation.

Built for NeuroX Hackathon (Gurugram, Masters' Union CDS Campus).

## Features

- 5-agent verification pipeline powered by Gemini 2.5 Flash
- ArmorIQ used for authorization and verifiable, auditable action logging
- Trust Score computation with transparency into each agent's verdict
- Notion audit logging for every scan
- FastAPI backend, fully async

## Agent Pipeline

| Agent | Role |
|---|---|
| ArmorEye | Visual/content authenticity check |
| ScamSense | Scam and fraud pattern detection |
| FactGuard | Factual accuracy / misinformation check |
| EmoAlert | Emotional manipulation detection |
| ArmorClaw | Malware link detection |

ArmorIQ is not one of the scanning agents. It handles authorization: each scan registers a plan, receives an intent token, and every agent action is logged against it for verifiability.

## Setup

```bash
git clone https://github.com/mahishika/armourlens-backend.git
cd armourlens-backend

python3 -m venv venv
source venv/bin/activate

pip install -r requirements.txt

cp .env.example .env
# fill in your real keys in .env
```

## Run

```bash
uvicorn main:app --reload --port 8000
```

Server runs at `http://127.0.0.1:8000`

## API

### POST /scan

Scans content through the full agent pipeline.

Request body:
```json
{
  "content": "text or URL to scan",
  "input_type": "text",
  "user_email": "user@example.com"
}
```

Response: Trust Score, individual agent verdicts, and final recommendation.

### GET /health

Health check endpoint, returns 200 OK if the server is running.

## Environment Variables

| Variable | Description |
|---|---|
| GEMINI_API_KEY | Google Gemini API key (2.5 Flash) |
| ARMORIQ_API_KEY | ArmorIQ platform API key |
| NOTION_TOKEN | Notion integration token |
| NOTION_DB_ID | Notion database ID for audit logs |

See `.env.example` for the full template. Never commit real values.

## ArmorIQ Authorization Layer

1. Register at platform.armoriq.ai
2. Create an API key from the API Dashboard
3. Set ARMORIQ_API_KEY in .env
4. Each scan registers a plan, receives an intent token, and every agent action is logged against it for verifiability

## Notion Audit Log Setup

1. Go to notion.so/my-integrations, create a new integration
2. Copy the integration token, set as NOTION_TOKEN
3. Create a database with these properties: Name (title), Trust Score (number), Verdict, Input, ArmorEye, ScamSense, FactGuard, EmoAlert, ArmorClaw, ArmorIQ (all rich_text)
4. Share the database with your integration
5. Copy the Database ID from the URL, set as NOTION_DB_ID

## Tech Stack

- Backend: FastAPI, Uvicorn
- AI: Gemini 2.5 Flash
- Authorization: ArmorIQ SDK
- Logging: Notion API
- Language: Python 3.11

## Author

Mahishika Chanana
