import os
import requests

# from .env
TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")


def send_telegram_alert(attack_type, probability, level):
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        print("telegram: no token or chat id")
        return
    text = f"🚨 Alert level: {level}\nAttack type: {attack_type}\nProbability: {probability:.2f}"
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    try:
        r = requests.post(url, json={"chat_id": TELEGRAM_CHAT_ID, "text": text}, timeout=5)
        print("telegram:", r.status_code)
    except requests.RequestException:
        print("telegram: connection error")
