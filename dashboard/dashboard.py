import os
import csv
import json
from datetime import datetime

import pandas as pd
import requests
import streamlit as st

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_FILE = os.path.join(BASE_DIR, "logs", "alerts_log.csv")
FEEDBACK_FILE = os.path.join(BASE_DIR, "logs", "feedback.csv")
FIG_DIR = os.path.join(BASE_DIR, "figures")

ICONS = {"HIGH": "🔴 HIGH", "MEDIUM": "🟠 MEDIUM", "LOW": "🟡 LOW"}

st.set_page_config(page_title="IDS Dashboard", layout="wide")
st.title("🛡️ Network Intrusion Detection Dashboard")


# read alerts from the log
def load_alerts():
    if not os.path.exists(LOG_FILE):
        return None
    df = pd.read_csv(LOG_FILE)
    if df.empty:
        return None
    df["key"] = df["time"].astype(str) + "|" + df["flow_id"].astype(str)
    marked = set()
    if os.path.exists(FEEDBACK_FILE):
        marked = set(pd.read_csv(FEEDBACK_FILE)["key"])
    df["false_alarm"] = df["key"].isin(marked)
    return df


# saved to a separate file
def mark_false_alarm(key):
    is_new = not os.path.exists(FEEDBACK_FILE)
    with open(FEEDBACK_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if is_new:
            writer.writerow(["key", "marked_at"])
        writer.writerow([key, datetime.now().strftime("%Y-%m-%d %H:%M:%S")])


# text to numbers for the chart
def parse_top_features(text):
    items = {}
    for part in str(text).split("; "):
        if "(" in part:
            name, val = part.rsplit("(", 1)
            items[name] = float(val.rstrip(")"))
    return pd.Series(items)


def live_tab():
    df = load_alerts()
    if df is None:
        st.info("No alerts yet. Start the simulator.")
        return

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total alerts", len(df))
    c2.metric("HIGH", int((df["level"] == "HIGH").sum()))
    c3.metric("MEDIUM", int((df["level"] == "MEDIUM").sum()))
    c4.metric("LOW", int((df["level"] == "LOW").sum()))
    c5.metric("False alarms", int(df["false_alarm"].sum()))

    counts = df["level"].value_counts().reindex(["HIGH", "MEDIUM", "LOW"]).fillna(0)
    st.bar_chart(counts)

    # newest first
    view = df.iloc[::-1].reset_index(drop=True)
    table = pd.DataFrame({
        "time": view["time"],
        "flow_id": view["flow_id"],
        "attack_type": view["attack_type"],
        "probability": view["probability"],
        "level": view["level"].map(ICONS),
        "false alarm": view["false_alarm"].map({True: "yes", False: ""}),
    })
    st.caption("Click a row to see this flow in detail")
    event = st.dataframe(table, on_select="rerun", selection_mode="single-row",
                         hide_index=True, key="alerts_table")

    rows = event.selection.rows
    if not rows:
        return
    r = view.iloc[rows[0]]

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
        st.caption("Positive bar = toward attack, negative = toward normal")
    with right:
        st.markdown("**Flow fields**")
        fields = json.loads(r["flow_json"])
        st.dataframe(pd.DataFrame({"field": list(fields.keys()),
                                   "value": [str(v) for v in fields.values()]}),
                     hide_index=True)

    if r["false_alarm"]:
        st.success("Already marked as false alarm")
    elif st.button("Mark as false alarm", key=f"fa_{r['key']}"):
        mark_false_alarm(r["key"])
        st.rerun()


# ===== Mizambekov Assanali =====
API_URL = os.getenv("API_URL", "http://127.0.0.1:8000")

# made by hand, not from dataset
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


# change ttl and see which model fails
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
        return
    st.subheader("Metrics")
    data = json.load(open(path))
    st.dataframe(pd.DataFrame(data["test_metrics"]), hide_index=True)
    st.subheader("Recall by attack type (low threshold)")
    st.dataframe(pd.DataFrame(data["recall_by_attack_type_low"]))
    path = os.path.join(BASE_DIR, "models", "thresholds.json")
    if os.path.exists(path):
        st.subheader("Thresholds")
        st.dataframe(pd.DataFrame(json.load(open(path))))
# ===== end Mizambekov Assanali =====


def model_tab():
    new_metrics()  # Mizambekov Assanali
    st.subheader("Charts")
    images = [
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
        path = os.path.join(FIG_DIR, fname)
        with cols[i % 2]:
            if os.path.exists(path):
                st.image(path, caption=title)
            else:
                st.warning(f"{fname} not found")


auto = st.checkbox("Auto-refresh every 3 seconds", value=True)
tab1, tab2, tab3, tab4 = st.tabs(["Live alerts", "Model info", "Check CSV", "Fool the IDS"])

with tab1:
    st.fragment(run_every="3s" if auto else None)(live_tab)()

with tab2:
    model_tab()

# ===== Mizambekov Assanali =====
with tab3:
    csv_tab()

with tab4:
    fool_tab()
# ===== end Mizambekov Assanali =====
