# ArmourLens Backend

FastAPI backend with ArmorIQ SDK integration for ArmourLens Digital Trust Agent.

## Setup

```bash
pip install -r requirements.txt
cp .env.example .env
# Fill in your keys in .env
```

## Run

```bash
uvicorn main:app --reload --port 8000
```

## API

POST /scan
{
  "content": "text/url to scan",
  "input_type": "text",
  "user_email": "user@example.com"
}

GET /health

## ArmorIQ Integration

1. Register at platform.armoriq.ai
2. Create API key in API Dashboard
3. Set ARMORIQ_API_KEY in .env
4. Each scan registers a plan → gets intent token → each agent action is logged

## Notion Setup

1. Go to notion.so/my-integrations → New Integration
2. Copy token → set NOTION_TOKEN
3. Create DB with: Name (title), Trust Score (number), Verdict, Input, ArmorEye, ScamSense, FactGuard, EmoAlert, ArmorIQ (all rich_text)
4. Share DB with your integration
5. Copy DB ID from URL → set NOTION_DB_ID
