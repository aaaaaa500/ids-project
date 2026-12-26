import math
import os
import joblib
import pandas as pd
import shap
from fastapi import FastAPI, HTTPException, UploadFile
from pydantic import BaseModel
from typing import Optional

from app.decision import get_level
from app.alerts import write_alert
from app.telegram_bot import send_telegram_alert

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# load models once at start
pipe = joblib.load(os.path.join(BASE_DIR, "models", "model.joblib"))
type_pipe = joblib.load(os.path.join(BASE_DIR, "models", "type_model.joblib"))
feature_columns = joblib.load(os.path.join(BASE_DIR, "models", "feature_columns.joblib"))
prep = pipe.named_steps["prep"]
model = pipe.named_steps["model"]
feature_names = prep.get_feature_names_out()
# shap shows why the model decided so
explainer = shap.TreeExplainer(model)

app = FastAPI(title="IDS API")

class Flow(BaseModel):
    features: dict
    flow_id: Optional[int] = None

# ===== Mizambekov Assanali =====
text_cols = ["proto", "service", "state"]
num_cols = [c for c in feature_columns if c not in text_cols]

models = {"model_A": (pipe, feature_columns)}
# model B = same but without ttl
path_b = os.path.join(BASE_DIR, "models", "model_no_ttl.joblib")
if os.path.exists(path_b):
    cols_b = joblib.load(os.path.join(BASE_DIR, "models", "feature_columns_no_ttl.joblib"))
    models["model_B"] = (joblib.load(path_b), cols_b)


# check input, 422 if something is wrong
def check_flow(f):
    for c in feature_columns:
        if c not in f:
            raise HTTPException(422, "no field " + c)
    for c in num_cols:
        try:
            f[c] = float(f[c])
        except (TypeError, ValueError):
            raise HTTPException(422, "bad value in " + c)
        if not math.isfinite(f[c]):
            raise HTTPException(422, "bad value in " + c)
    for c in text_cols:
        f[c] = str(f[c])


def get_prob(name, f):
    m, cols = models[name]
    return round(float(m.predict_proba(pd.DataFrame([f])[cols])[0, 1]), 4)


# check many flows from csv
@app.post("/predict_csv")
def predict_csv(file: UploadFile):
    try:
        df = pd.read_csv(file.file)
    except ValueError:
        raise HTTPException(422, "bad csv")
    for c in feature_columns:
        if c not in df.columns:
            raise HTTPException(422, "no column " + c)

    total = len(df)
    df = df[feature_columns].copy()
    for c in num_cols:
        df[c] = pd.to_numeric(df[c], errors="coerce")
    # skip bad rows
    df = df.replace([math.inf, -math.inf], math.nan).dropna()
    if len(df) == 0:
        raise HTTPException(422, "no good rows")

    p = pipe.predict_proba(df)[:, 1]
    df["row"] = df.index + 1
    df["probability"] = p.round(4)
    df["level"] = [get_level(x) for x in p]
    bad = df[df["level"] != "NORMAL"].sort_values("probability", ascending=False)
    count = len(bad)
    bad = bad.head(1000)
    if count > 0:
        bad["attack_type"] = type_pipe.predict(bad[feature_columns])
        bad = bad[["row", "probability", "level", "attack_type", "proto", "service", "sbytes", "dur"]]
    return {"total": total, "skipped": total - len(df), "suspicious": count,
            "rows": bad.to_dict("records") if count > 0 else []}


class Compare(BaseModel):
    features: dict
    changes: dict


# fool the ids: before and after changes
@app.post("/compare")
def compare(data: Compare):
    old = data.features
    check_flow(old)
    new = {**old, **data.changes}
    check_flow(new)
    # these fields depend on size and duration
    if new["sbytes"] != old["sbytes"] or new["dur"] != old["dur"]:
        if new["spkts"] > 0 and new["dur"] > 0:
            new["smean"] = round(new["sbytes"] / new["spkts"])
            new["sload"] = new["sbytes"] * 8 * (new["spkts"] - 1) / new["spkts"] / new["dur"]
            new["rate"] = (new["spkts"] + new["dpkts"] - 1) / new["dur"]
    res = {}
    for name in models:
        p1 = get_prob(name, old)
        p2 = get_prob(name, new)
        res[name] = {"before": p1, "level_before": get_level(p1, name),
                     "after": p2, "level_after": get_level(p2, name)}
    return res
# ===== end Mizambekov Assanali =====


@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/predict")
def predict(flow: Flow):
    check_flow(flow.features)  # Mizambekov Assanali
    df = pd.DataFrame([flow.features])[feature_columns]
    probability = float(pipe.predict_proba(df)[0, 1])
    level = get_level(probability)

    # normal, nothing to do
    if level == "NORMAL":
        return {"probability": round(probability, 4), "level": level, "attack_type": None, "top_features": ""}

    x = prep.transform(df)
    if hasattr(x, "toarray"):
        x = x.toarray()
    values = explainer(x).values
    if values.ndim == 3:
        values = values[:, :, 1]
    # top 5 reasons
    names = [n.split("__", 1)[1] for n in feature_names]
    pairs = sorted(zip(names, values[0]), key=lambda t: abs(t[1]), reverse=True)[:5]
    top_features = "; ".join(f"{n}({v:+.2f})" for n, v in pairs)

    # second model, only for attacks
    attack_type = str(type_pipe.predict(df)[0])
    write_alert(flow.flow_id, attack_type, probability, level, top_features, flow.features)
    if level in ("HIGH", "MEDIUM"):
        send_telegram_alert(attack_type, probability, level)
    return {"probability": round(probability, 4), "level": level,
            "attack_type": attack_type, "top_features": top_features}
