# Network Intrusion Detection System (UNSW-NB15)

ML system that detects attacks in network connections and sends alerts by risk level.

## How it works
1. Offline: notebooks clean the data, train models (Logistic Regression, LightGBM, Random Forest) and save the best pipeline to `models/model.joblib`.
2. Online: a FastAPI service loads the model, returns attack probability, and a decision engine turns it into a risk level:
   HIGH (>= 0.9), MEDIUM (0.7-0.9), LOW (0.5-0.7), NORMAL (< 0.5).
3. Alerts are saved to `logs/alerts_log.csv`, HIGH and MEDIUM are also sent to Telegram.
4. A Streamlit dashboard shows alerts, per-flow SHAP explanations, model metrics, and lets the admin mark false alarms.

In the demo, `simulator/simulate.py` plays the role of a network sensor: it sends rows from the test set to the API.

## Project structure
- `notebooks/` - 01 cleaning and EDA, 02 preprocessing and modelling, 03 evaluation, thresholds, SHAP
- `app/` - FastAPI service, decision engine, alert log, Telegram
- `dashboard/` - Streamlit dashboard
- `simulator/` - traffic simulator
- `models/` - saved model
- `figures/` - charts from the notebooks
- `data/` - dataset (not included, see below)

## Data
Download UNSW-NB15 `training-set` and `testing-set` csv files (the larger one, ~175k rows, is for training) and put them in `data/` as:
- `UNSW_NB15_training-set.csv`
- `UNSW_NB15_testing-set.csv`

## Run the notebooks
```
pip install -r requirements.txt
```
Run `01`, `02`, `03` in order (Restart and Run All). Notebook 1 creates `data/train_clean.csv` and `data/test_clean.csv`, notebook 2 creates `models/`.

## Run the system (Docker)
1. (Optional) create `.env` for Telegram alerts:
```
TELEGRAM_TOKEN=your_bot_token
TELEGRAM_CHAT_ID=your_chat_id
```
2. Start API and dashboard:
```
docker compose up --build
```
3. Open the dashboard at http://localhost:8501 and the API at http://localhost:8000/health
4. In another terminal run the simulator:
```
python simulator/simulate.py
```
Without the Telegram variables the system still works, only messages are not sent.

## Limitations
- UNSW-NB15 is synthetic lab traffic, results on real networks may differ.
- In the demo the attack type comes from the dataset labels; the model itself only predicts attack / normal.
- The model relies heavily on `sttl`, which may be a dataset artifact.