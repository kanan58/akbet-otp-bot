from fastapi import FastAPI

# Inactive on purpose: the Telegram bot webhook belongs to the AKbet website API
# (services/api/src/auth/telegramWebhook.ts). This service must NOT register a webhook.
api = FastAPI()


@api.get("/")
async def health():
    return {"ok": True, "v": 2, "role": "inactive"}
