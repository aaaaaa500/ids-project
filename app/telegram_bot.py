import os
import requests

TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN")      # bot password / пароль бота
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")  # where to send / куда слать

def send_telegram_alert(attack_type, probability, level):
    # If token is not set, skip (the API must not crash)
    # Если токен не задан, пропускаем (API не должен падать)
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        return
    text = f"🚨 Alert level: {level}\nAttack type: {attack_type}\nProbability: {probability:.2f}"
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    try:
        requests.post(url, json={"chat_id": TELEGRAM_CHAT_ID, "text": text}, timeout=5)
    except requests.RequestException:
        pass  # Telegram problems must not break the API / проблемы Telegram не ломают API