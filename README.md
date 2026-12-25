# Network Intrusion Detection System (UNSW-NB15)

The project finds attacks in network flows. It gives the attack probability, risk level, attack type and main reasons (SHAP).

Main question: does the model learn attacks, or does it just remember the lab (TTL features)?

## Data
Download UNSW-NB15 from https://research.unsw.edu.au/projects/unsw-nb15-dataset and put in `data/`:
- `UNSW_NB15_training-set.csv` (175341 rows)
- `UNSW_NB15_testing-set.csv` (82332 rows)

## Notebooks
Python 3.11
```
pip install -r requirements.txt
pip install notebook
```
Run in this order:
1. `data_cleaning_eda`
2. `preprocessing_modelling`
3. `evaluation_thresholds_shap`
4. `attack_type_model`

## Run
```
docker compose up --build
```
Without Docker (two terminals):
```
uvicorn app.main:app --port 8000
streamlit run dashboard/dashboard.py
```
- Dashboard: http://localhost:8501
- API: http://localhost:8000/docs

Demo traffic (needs `data/test_clean.csv` from notebook 1):
```
python simulator/simulate.py
```
For Telegram alerts create `.env`:
```
TELEGRAM_TOKEN=...
TELEGRAM_CHAT_ID=...
```

## API
- `POST /predict` - check one flow
- `POST /predict_csv` - check a CSV file
- `POST /compare` - change a flow and compare the models

## Models
- Model A: all features (`model.joblib`, `feature_columns.joblib`)
- Model B: no `sttl`, `dttl`, `ct_state_ttl` (`model_no_ttl.joblib`, `feature_columns_no_ttl.joblib`)

Optional files in `models/`:
```
thresholds.json: {"model_a": {"low": 0.5, "medium": 0.7, "high": 0.9}, "model_b": {"low": 0.5, "medium": 0.7, "high": 0.9}}
metrics.json: {"model_a": {"roc_auc": 0.0, "recall": 0.0}, "model_b": {"roc_auc": 0.0, "recall": 0.0}}
```
Numbers here only show the format.

## Limitations
- The dataset is lab traffic, results on a real network can be different.
- The system gets ready flow features, it does not capture traffic.
