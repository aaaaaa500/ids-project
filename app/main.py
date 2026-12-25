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

# Load the saved pipeline once, when the API starts
# Загружаем сохранённый пайплайн один раз, при старте API
pipe = joblib.load(os.path.join(BASE_DIR, "models", "model.joblib"))                      # pipe = preparation + model / подготовка + модель
type_pipe = joblib.load(os.path.join(BASE_DIR, "models", "type_model.joblib"))
feature_columns = joblib.load(os.path.join(BASE_DIR, "models", "feature_columns.joblib"))  # feature_columns = columns the model expects / столбцы, которые ждёт модель
prep = pipe.named_steps["prep"]
model = pipe.named_steps["model"]
feature_names = prep.get_feature_names_out()   # names after preparation / названия после подготовки
explainer = shap.TreeExplainer(model)          # explainer = calculates SHAP for one flow / считает SHAP для одного потока

app = FastAPI(title="IDS API")

class Flow(BaseModel):
    features: dict                    # features = all fields of the connection / все поля соединения
    flow_id: Optional[int] = None     # flow_id = row number (for the log) / номер потока (для журнала)
    attack_type: Optional[str] = None # attack_type = known type, used only in the demo / известный тип, только для демо

# ===== Mizambekov Assanali =====
text_cols = ["proto", "service", "state"]
num_cols = [c for c in feature_columns if c not in text_cols]

models = {"model_A": (pipe, feature_columns)}
path_b = os.path.join(BASE_DIR, "models", "model_no_ttl.joblib")
if os.path.exists(path_b):
    cols_b = joblib.load(os.path.join(BASE_DIR, "models", "feature_columns_no_ttl.joblib"))
    models["model_B"] = (joblib.load(path_b), cols_b)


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


@app.post("/compare")
def compare(data: Compare):
    old = data.features
    check_flow(old)
    new = {**old, **data.changes}
    check_flow(new)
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
    # Check that the service is alive / проверка, что сервис жив
    return {"status": "ok"}

@app.post("/predict")
def predict(flow: Flow):
    check_flow(flow.features)  # Mizambekov Assanali
    # One-row table with columns in the right order
    # Таблица из одной строки со столбцами в нужном порядке
    df = pd.DataFrame([flow.features])[feature_columns]
    probability = float(pipe.predict_proba(df)[0, 1])  # probability = attack chance 0..1 / вероятность атаки 0..1
    level = get_level(probability)

    top_features = ""
    if level != "NORMAL":
        # Local SHAP: which fields pushed the probability up most for THIS flow
        # Локальный SHAP: какие поля сильнее всего подняли вероятность именно для ЭТОГО потока
        Xs = prep.transform(df)
        if hasattr(Xs, "toarray"):
            Xs = Xs.toarray()
        values = explainer(Xs).values
        if values.ndim == 3:
            values = values[:, :, 1]
        contrib = pd.Series(values[0], index=feature_names)  # contrib = contribution of each feature / вклад каждого признака
        contrib.index = [n.split("__", 1)[1] for n in contrib.index]  # remove prefix cat__ / num__ / убираем приставку
        top = contrib.reindex(contrib.abs().sort_values(ascending=False).index).head(5)
        top_features = "; ".join(f"{n}({v:+.2f})" for n, v in top.items())

        attack_type = str(type_pipe.predict(df)[0])
        write_alert(flow.flow_id, attack_type, probability, level, top_features, flow.features)
        if level in ("HIGH", "MEDIUM"):  # LOW goes only to the log, so the bot does not spam / LOW только в журнал, чтобы бот не спамил
            send_telegram_alert(attack_type, probability, level)

    return {"probability": round(probability, 4), "level": level,
            "attack_type": attack_type if level != "NORMAL" else None,
            "top_features": top_features}
