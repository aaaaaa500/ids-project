# ===== Mizambekov Assanali =====
import json
import os

thresholds = {
    "model_a": {"low": 0.5, "medium": 0.7, "high": 0.9},
    "model_b": {"low": 0.5, "medium": 0.7, "high": 0.9},
}
path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models", "thresholds.json")
if os.path.exists(path):
    thresholds = json.load(open(path))


def get_level(probability, name="model_a"):
    t = thresholds[name]
    if probability >= t["high"]:
        return "HIGH"
    if probability >= t["medium"]:
        return "MEDIUM"
    if probability >= t["low"]:
        return "LOW"
    return "NORMAL"
# ===== end Mizambekov Assanali =====
