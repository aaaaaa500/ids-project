import csv
import os
import json
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_FILE = os.path.join(BASE_DIR, "logs", "alerts_log.csv")

COLUMNS = ["time", "flow_id", "attack_type", "probability", "level",
           "top_features", "flow_json", "false_alarm"]

# save alert to csv
def write_alert(flow_id, attack_type, probability, level, top_features, features):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    is_new = not os.path.exists(LOG_FILE)
    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if is_new:
            writer.writerow(COLUMNS)
        writer.writerow([datetime.now().strftime("%Y-%m-%d %H:%M:%S"), flow_id, attack_type,
                         round(probability, 4), level, top_features,
                         json.dumps(features), 0])
