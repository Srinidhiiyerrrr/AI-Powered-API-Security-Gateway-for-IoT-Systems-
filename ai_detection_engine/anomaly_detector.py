import pandas as pd
from sklearn.ensemble import IsolationForest

from storage import readings
from telemetry import SENSORS as SENSOR_FIELDS


def load_logs():

    logs = readings()

    rows = []

    for entry in logs:
        record = entry["data"]
        row = {field: record[field] for field in SENSOR_FIELDS if field in record}
        if row:
            rows.append(row)

    df = pd.DataFrame(rows)
    return df.fillna(df.median(numeric_only=True)) if not df.empty else df


def train_model(df):

    model = IsolationForest(contamination=0.1)
    model.fit(df)
    return model


def detect_anomalies(model, df):

    predictions = model.predict(df)
    df = df.copy()
    df["anomaly"] = predictions
    return df


if __name__ == "__main__":
    df = load_logs()

    if df.empty:
        print("No usable log data found yet.")
    else:
        model = train_model(df)
        result = detect_anomalies(model, df)
        print(result)
