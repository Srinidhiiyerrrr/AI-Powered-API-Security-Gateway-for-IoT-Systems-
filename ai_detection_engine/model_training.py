import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest

from storage import ROOT, readings
from telemetry import SENSORS as SENSOR_FIELDS

MODEL_FILE = ROOT / "database" / "anomaly_model.pkl"

# crude sanity bounds to drop obviously-broken training rows
# (e.g. attack traffic) so the model learns "normal", not "attack"
SANITY_BOUNDS = {
    "temperature": (-20, 80),
    "humidity": (0, 100),
    "gas": (0, 2000),
    "pressure": (800, 1100),
    "battery": (0, 5),
}


def train_model():

    logs = readings()

    rows = []

    for entry in logs:
        record = entry["data"]
        row = {}
        skip = False

        for field in SENSOR_FIELDS:
            if field not in record:
                continue
            value = record[field]
            lo, hi = SANITY_BOUNDS[field]
            if value < lo or value > hi:
                skip = True
                break
            row[field] = value

        if skip or not row:
            continue

        rows.append(row)

    df = pd.DataFrame(rows)

    if df.empty:
        raise RuntimeError(
            "No usable readings in the local database. "
            "Collect representative sensor "
            "data before training."
        )

    # fill any sensors a particular device doesn't report with the column
    # median, so the model always sees a fixed-width feature vector
    medians = df.median(numeric_only=True).to_dict()
    df = df.fillna(medians)

    print("Training data statistics:")
    print(df.describe())
    print(f"Features used: {list(df.columns)}")

    model = IsolationForest(
        contamination=0.02,
        random_state=42,
    )

    model.fit(df)

    # save the model together with the exact column order + medians it
    # expects, so gateway_server.py can build a matching DataFrame at
    # inference time even when a request is missing some sensor fields
    joblib.dump(
        {"model": model, "columns": list(df.columns), "medians": medians},
        MODEL_FILE,
    )

    print(f"Model trained on columns {list(df.columns)} and saved to {MODEL_FILE}")


if __name__ == "__main__":
    train_model()
