# TESTtolli — Internetga chiqarish va SMS tasdiqlash qo'llanmasi

## 1. SMS tasdiqlash kodini yoqish
`main.py` da `/api/register/send-sms` tayyor sozlangan. Quyidagi usullardan birini muhit o'zgaruvchisi (Environment Variable) sifatida kiriting:
- **Eskiz.uz SMS:** `ESKIZ_EMAIL`, `ESKIZ_PASSWORD`, `ESKIZ_FROM=4546`
- **Telegram Bot:** `TG_SMS_BOT_TOKEN` va `TG_SMS_CHAT_ID`
- **Maxsus Webhook:** `SMS_WEBHOOK_URL`

## 2. Internetga chiqarish (Render / Railway / VPS)
Ishga tushirish buyrug'i:
`uvicorn main:app --host 0.0.0.0 --port $PORT`
