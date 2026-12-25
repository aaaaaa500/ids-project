import os
import time
import joblib
import pandas as pd
import requests

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
feature_columns = joblib.load(os.path.join(BASE_DIR, "models", "feature_columns.joblib"))
test = pd.read_csv(os.path.join(BASE_DIR, "data", "test_clean.csv"))

N = 30  
sample = test.sample(N, random_state=1).reset_index()  

for _, row in sample.iterrows():
    body = {
        "features": {c: row[c] for c in feature_columns},
        "flow_id": int(row["index"]),
        "attack_type": row["attack_cat"], 
    }
    r = requests.post("http://127.0.0.1:8000/predict", json=body, timeout=10)
    res = r.json() 
    print("true:", row["attack_cat"], "| predicted:", res["attack_type"], "|", res["level"], res["probability"])
    time.sleep(1) 