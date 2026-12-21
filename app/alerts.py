import csv
import os
import json
from datetime import datetime

# BASE_DIR = ids-project folder (one level above app/)
# BASE_DIR = папка ids-project (на уровень выше app/)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_FILE = os.path.join(BASE_DIR, "logs", "alerts_log.csv")  # LOG_FILE = alert log path / путь к журналу алертов

COLUMNS = ["time", "flow_id", "attack_type", "probability", "level",
           "top_features", "flow_json", "false_alarm"]

def write_alert(flow_id, attack_type, probability, level, top_features, features):
    """
    Adds one row to alerts_log.csv.
    Добавляет одну строку в alerts_log.csv.
    top_features = text with the most important features (from SHAP) / текст с главными признаками (из SHAP)
    features = all fields of the flow, saved as JSON / все поля потока, сохраняем как JSON
    """
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    is_new = not os.path.exists(LOG_FILE)  # file not created yet? / файл ещё не создан?
    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if is_new:
            writer.writerow(COLUMNS)  # header only once / заголовок один раз
        writer.writerow([datetime.now().strftime("%Y-%m-%d %H:%M:%S"), flow_id, attack_type,
                         round(probability, 4), level, top_features,
                         json.dumps(features), 0])