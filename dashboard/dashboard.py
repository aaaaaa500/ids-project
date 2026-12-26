import os
import csv
import json
from datetime import datetime

import pandas as pd
import requests
import streamlit as st

# BASE_DIR = ids-project folder (one level above dashboard/)
# BASE_DIR = папка ids-project (на уровень выше dashboard/)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_FILE = os.path.join(BASE_DIR, "logs", "alerts_log.csv")        # LOG_FILE = alerts written by the API / алерты, которые пишет API
FEEDBACK_FILE = os.path.join(BASE_DIR, "logs", "feedback.csv")     # FEEDBACK_FILE = alerts marked as false alarm / алерты, отмеченные как ложные
FIG_DIR = os.path.join(BASE_DIR, "figures")                        # FIG_DIR = charts from the notebooks / графики из ноутбуков

# ICONS = pretty label for each risk level / красивая подпись для каждого уровня риска
ICONS = {"HIGH": "🔴 HIGH", "MEDIUM": "🟠 MEDIUM", "LOW": "🟡 LOW"}

st.set_page_config(page_title="IDS Dashboard", layout="wide")
st.title("🛡️ Network Intrusion Detection Dashboard")


def load_alerts():
    """
    Reads alerts_log.csv and marks false alarms from feedback.csv.
    Читает alerts_log.csv и отмечает ложные тревоги из feedback.csv.
    """
    if not os.path.exists(LOG_FILE):
        return None
    df = pd.read_csv(LOG_FILE)  # df = table with all alerts / таблица со всеми алертами
    if df.empty:
        return None
    # key = unique id of an alert (time + flow id) / key = уникальный id алерта (время + номер потока)
    df["key"] = df["time"].astype(str) + "|" + df["flow_id"].astype(str)
    marked = set()  # marked = keys of alerts marked as false alarm / ключи алертов, отмеченных как ложные
    if os.path.exists(FEEDBACK_FILE):
        marked = set(pd.read_csv(FEEDBACK_FILE)["key"])
    df["false_alarm"] = df["key"].isin(marked)
    return df


def mark_false_alarm(key):
    """
    Saves the admin feedback in a separate file, so we never edit the API log.
    Сохраняет отметку админа в отдельный файл, чтобы не трогать журнал API.
    """
    is_new = not os.path.exists(FEEDBACK_FILE)
    with open(FEEDBACK_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if is_new:
            writer.writerow(["key", "marked_at"])
        writer.writerow([key, datetime.now().strftime("%Y-%m-%d %H:%M:%S")])


def parse_top_features(text):
    """
    Turns 'sttl(+3.45); ct_state_ttl(+1.51)' into a table of numbers.
    Превращает строку 'sttl(+3.45); ct_state_ttl(+1.51)' в таблицу чисел.
    """
    items = {}  # items = feature name -> SHAP value / название признака -> значение SHAP
    for part in str(text).split("; "):
        if "(" in part:
            name, val = part.rsplit("(", 1)
            items[name] = float(val.rstrip(")"))
    return pd.Series(items)


def live_tab():
    df = load_alerts()  # df = all alerts / все алерты
    if df is None:
        st.info("No alerts yet. Start the simulator. / Алертов пока нет. Запусти симулятор.")
        return

    # ---- Cards at the top / Карточки сверху ----
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total alerts", len(df))
    c2.metric("HIGH", int((df["level"] == "HIGH").sum()))
    c3.metric("MEDIUM", int((df["level"] == "MEDIUM").sum()))
    c4.metric("LOW", int((df["level"] == "LOW").sum()))
    c5.metric("False alarms", int(df["false_alarm"].sum()))

    # ---- Chart: alerts by level / График: алерты по уровням ----
    counts = df["level"].value_counts().reindex(["HIGH", "MEDIUM", "LOW"]).fillna(0)  # counts = number of alerts per level / число алертов на каждый уровень
    st.bar_chart(counts)

    # ---- Table, newest first / Таблица, новые сверху ----
    view = df.iloc[::-1].reset_index(drop=True)  # view = same table reversed / та же таблица в обратном порядке
    table = pd.DataFrame({
        "time": view["time"],
        "flow_id": view["flow_id"],
        "attack_type": view["attack_type"],
        "probability": view["probability"],
        "level": view["level"].map(ICONS),
        "false alarm": view["false_alarm"].map({True: "yes", False: ""}),
    })
    st.caption("Click a row to see this flow in detail. / Нажми на строку, чтобы посмотреть поток подробно.")
    event = st.dataframe(table, on_select="rerun", selection_mode="single-row",
                         hide_index=True, key="alerts_table")

    # ---- Details of the selected flow / Подробности выбранного потока ----
    rows = event.selection.rows  # rows = numbers of selected rows / номера выбранных строк
    if not rows:
        return
    r = view.iloc[rows[0]]  # r = the selected alert / выбранный алерт

    st.divider()
    st.subheader(f"Flow {r['flow_id']}")
    d1, d2, d3 = st.columns(3)
    d1.metric("Attack probability", f"{r['probability']:.3f}")
    d2.metric("Risk level", r["level"])
    d3.metric("Attack type (predicted)", r["attack_type"])

    left, right = st.columns(2)
    with left:
        st.markdown("**Why the model decided this (local SHAP)**")
        st.bar_chart(parse_top_features(r["top_features"]))
        st.caption("Positive bar = pushes toward attack, negative = toward normal. "
                   "Положительный столбик = толкает к атаке, отрицательный = к норме.")
    with right:
        st.markdown("**Flow fields / Поля потока**")
        fields = json.loads(r["flow_json"])  # fields = all fields of the connection / все поля соединения
        # value is turned to text, otherwise mixed types break the table
        # значения превращаем в текст, иначе смешанные типы ломают таблицу
        st.dataframe(pd.DataFrame({"field": list(fields.keys()),
                                   "value": [str(v) for v in fields.values()]}),
                     hide_index=True)

    if r["false_alarm"]:
        st.success("Already marked as false alarm. / Уже отмечено как ложная тревога.")
    elif st.button("Mark as false alarm / Ложная тревога", key=f"fa_{r['key']}"):
        mark_false_alarm(r["key"])
        st.rerun()


# ===== Mizambekov Assanali =====
API_URL = os.getenv("API_URL", "http://127.0.0.1:8000")

EXAMPLE = {
    "dur": 0.000009, "proto": "udp", "service": "dns", "state": "INT", "spkts": 2, "dpkts": 0,
    "sbytes": 114, "dbytes": 0, "rate": 111111.1, "sttl": 254, "dttl": 0, "sload": 50666664, "dload": 0,
    "sloss": 0, "dloss": 0, "sinpkt": 0.009, "dinpkt": 0, "sjit": 0, "djit": 0, "swin": 0, "stcpb": 0,
    "dtcpb": 0, "dwin": 0, "tcprtt": 0, "synack": 0, "ackdat": 0, "smean": 57, "dmean": 0,
    "trans_depth": 0, "response_body_len": 0, "ct_srv_src": 30, "ct_state_ttl": 2, "ct_dst_ltm": 30,
    "ct_src_dport_ltm": 30, "ct_dst_sport_ltm": 15, "ct_dst_src_ltm": 30, "is_ftp_login": 0,
    "ct_ftp_cmd": 0, "ct_flw_http_mthd": 0, "ct_src_ltm": 30, "ct_srv_dst": 30, "is_sm_ips_ports": 0,
}


def csv_tab():
    st.subheader("Check CSV")
    file = st.file_uploader("CSV file", type="csv")
    if file is None or not st.button("Check"):
        return
    try:
        r = requests.post(API_URL + "/predict_csv", files={"file": file.getvalue()}, timeout=120)
    except requests.RequestException:
        st.error("API is not working")
        return
    if r.status_code != 200:
        st.error(r.text)
        return
    res = r.json()
    c1, c2, c3 = st.columns(3)
    c1.metric("Total flows", res["total"])
    c2.metric("Suspicious", res["suspicious"])
    c3.metric("Skipped bad rows", res["skipped"])
    st.write("Top 1000 most dangerous flows")
    st.dataframe(pd.DataFrame(res["rows"]), hide_index=True)


def fool_tab():
    st.subheader("Fool the IDS")
    st.write("Change the attack and check if the models still catch it")
    flows = {"Example (made by hand)": EXAMPLE}
    df = load_alerts()
    if df is not None:
        for _, r in df.tail(20).iterrows():
            flows[f"{r['time']} flow {r['flow_id']} {r['attack_type']}"] = json.loads(r["flow_json"])
    name = st.selectbox("Attack", list(flows))
    flow = flows[name]

    sttl = st.slider("sttl", 0, 255, int(flow["sttl"]), key="sttl" + name)
    ct = st.slider("ct_state_ttl", 0, 6, int(flow["ct_state_ttl"]), key="ct" + name)
    size = st.slider("sbytes x", 1, 50, 1, key="size" + name)
    dur = st.slider("dur x", 1, 1000, 1, key="dur" + name)
    changes = {"sttl": sttl, "ct_state_ttl": ct, "sbytes": flow["sbytes"] * size, "dur": flow["dur"] * dur}
    try:
        r = requests.post(API_URL + "/compare", json={"features": flow, "changes": changes}, timeout=30)
    except requests.RequestException:
        st.error("API is not working")
        return
    if r.status_code != 200:
        st.error(r.text)
        return

    names = {"model_A": "Model A (all features)", "model_B": "Model B (no TTL)"}
    for key, m in r.json().items():
        st.metric(names[key], m["after"], round(m["after"] - m["before"], 4))
        if m["level_before"] == "NORMAL":
            st.info("Not caught even before changes")
        elif m["level_after"] == "NORMAL":
            st.error("FOOLED")
        else:
            st.success("CAUGHT, level " + m["level_after"])


def new_metrics():
    path = os.path.join(BASE_DIR, "models", "metrics.json")
    if not os.path.exists(path):
        return False
    st.subheader("Metrics")
    data = json.load(open(path))
    st.dataframe(pd.DataFrame(data["test_metrics"]), hide_index=True)
    st.subheader("Recall by attack type (low threshold)")
    st.dataframe(pd.DataFrame(data["recall_by_attack_type_low"]))
    path = os.path.join(BASE_DIR, "models", "thresholds.json")
    if os.path.exists(path):
        st.subheader("Thresholds")
        st.dataframe(pd.DataFrame(json.load(open(path))))
    return True
# ===== end Mizambekov Assanali =====


def model_tab():
    if not new_metrics():  # Mizambekov Assanali
        # Numbers are copied from notebook 3 (update them if you retrain the model)
        # Цифры скопированы из ноутбука 3 (обнови их, если переобучишь модель)
        st.subheader("Model: LightGBM (test set, threshold 0.5)")
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("ROC-AUC", "0.9844")
        m2.metric("Precision", "0.8234")
        m3.metric("Recall", "0.9846")
        m4.metric("F1", "0.8968")

        st.subheader("Threshold analysis / Анализ порогов")
        threshold_df = pd.DataFrame({
            "threshold": [0.3, 0.5, 0.7, 0.9],
            "caught_attacks": [45153, 44633, 43601, 41143],
            "missed_attacks": [179, 699, 1731, 4189],
            "false_alarms": [13744, 9573, 5387, 1564],
            "precision": [0.767, 0.823, 0.890, 0.963],
            "recall": [0.996, 0.985, 0.962, 0.908],
        })
        st.dataframe(threshold_df, hide_index=True)

        st.subheader("Risk levels (Decision engine) / Уровни риска")
        st.dataframe(pd.DataFrame({
            "level": ["HIGH", "MEDIUM", "LOW", "NORMAL"],
            "probability": [">= 0.9", "0.7 - 0.9", "0.5 - 0.7", "< 0.5"],
            "action": ["Telegram + log", "Telegram + log", "log only", "no action"],
        }), hide_index=True)

    st.subheader("Charts / Графики")
    images = [  # images = (file name, title) / (имя файла, заголовок)
        ("shap_global.png", "Global SHAP (most important features)"),
        ("confusion_matrix.png", "Confusion matrix"),
        ("roc_curve.png", "ROC curve"),
        ("threshold_analysis.png", "Precision and recall by threshold"),
        ("recall_by_attack_type.png", "Recall per attack type"),
        ("ttl_robustness.png", "Fool the IDS: missed attacks"),  # Mizambekov Assanali
        ("metrics_A_B.png", "Model A vs Model B"),  # Mizambekov Assanali
        ("feature_importance_A_B.png", "Feature importance A vs B"),  # Mizambekov Assanali
        ("class_balance.png", "Class balance"),
        ("attack_types.png", "Attack types"),
        ("top_correlations.png", "Top correlations with label"),
    ]
    cols = st.columns(2)
    for i, (fname, title) in enumerate(images):
        path = os.path.join(FIG_DIR, fname)  # path = full path to the picture / полный путь к картинке
        with cols[i % 2]:
            if os.path.exists(path):
                st.image(path, caption=title)
            else:
                st.warning(f"{fname} not found. / не найден.")


# ---- Page layout / Устройство страницы ----
auto = st.checkbox("Auto-refresh every 3 seconds / Автообновление каждые 3 секунды", value=True)
tab1, tab2, tab3, tab4 = st.tabs(["Live alerts", "Model info", "Check CSV", "Fool the IDS"])

with tab1:
    # fragment with run_every refreshes only this block, not the whole page
    # fragment с run_every обновляет только этот блок, а не всю страницу
    st.fragment(run_every="3s" if auto else None)(live_tab)()

with tab2:
    model_tab()

# ===== Mizambekov Assanali =====
with tab3:
    csv_tab()

with tab4:
    fool_tab()
# ===== end Mizambekov Assanali =====
