import os
import json
import pandas as pd
import xgboost as xgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, roc_auc_score, precision_recall_curve, auc
from ml_engine.feature_extractor import extract_features

def load_or_generate_dataset(csv_path: str = "ml_engine/data/training_findings.csv") -> pd.DataFrame:
    """
    Loads processed NIST Juliet / Big-Vul findings if available, 
    or bootstraps a starter dataset of real vs. dummy findings for immediate pipeline testing.
    """
    if os.path.exists(csv_path):
        return pd.read_csv(csv_path)

    # Starter bootstrap records (Replace/augment with Big-Vul & NIST Juliet CWE parsers)
    samples = [
        # True Positives (label = 1)
        {"matched_string": "AKIAIOSFODNN7EXAMPLE99X", "code_snippet": "client = boto3.client('s3', aws_access_key_id='AKIAIOSFODNN7EXAMPLE99X')", "file_path": "src/api/storage.py", "scanner_confidence": "HIGH", "label": 1},
        {"matched_string": "ghp_9x8K2mPqL7vR4wZnJ1cT5yB8nM3qW6eR", "code_snippet": "if env == 'prod':\n    headers = {'Authorization': 'token ghp_9x8K2mPqL7vR4wZnJ1cT5yB8nM3qW6eR'}", "file_path": "app/core/github_sync.py", "scanner_confidence": "HIGH", "label": 1},
        {"matched_string": "SELECT * FROM users WHERE id = " + "user_input", "code_snippet": "def get_user(user_input):\n    if user_input:\n        cursor.execute('SELECT * FROM users WHERE id = ' + user_input)", "file_path": "src/db/queries.py", "scanner_confidence": "HIGH", "label": 1},
        # False Positives (label = 0)
        {"matched_string": "DUMMY_KEY_123456", "code_snippet": "API_KEY = 'DUMMY_KEY_123456'", "file_path": "tests/test_auth.py", "scanner_confidence": "MEDIUM", "label": 0},
        {"matched_string": "your-api-key-here", "code_snippet": "config = {'key': 'your-api-key-here'}", "file_path": "docs/examples/setup.py", "scanner_confidence": "LOW", "label": 0},
        {"matched_string": "MOCK_STRIPE_KEY_0001", "code_snippet": "def mock_stripe():\n    return 'MOCK_STRIPE_KEY_0001'", "file_path": "tests/mocks/payment_mock.py", "scanner_confidence": "MEDIUM", "label": 0},
    ] * 40  # Replicated for baseline train/val split demonstration

    rows = []
    for item in samples:
        feats = extract_features(item)
        feats["label"] = item["label"]
        rows.append(feats)

    df = pd.DataFrame(rows)
    os.makedirs(os.path.dirname(csv_path), exist_ok=True)
    df.to_csv(csv_path, index=False)
    return df

def train():
    df = load_or_generate_dataset()
    X = df.drop(columns=["label"])
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = xgb.XGBClassifier(
        n_estimators=200,
        max_depth=4,
        learning_rate=0.05,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="logloss",
        random_state=42
    )
    model.fit(X_train, y_train)

    # Evaluate using PR-AUC & ROC-AUC (critical for imbalanced vulnerability data)
    probs = model.predict_proba(X_test)[:, 1]
    preds = (probs >= 0.5).astype(int)

    precision, recall, _ = precision_recall_curve(y_test, probs)
    pr_auc = auc(recall, precision)

    print(f"ROC-AUC: {roc_auc_score(y_test, probs):.4f} | PR-AUC: {pr_auc:.4f}")
    print(classification_report(y_test, preds))

    os.makedirs("ml_engine/artifacts", exist_ok=True)
    model.save_model("ml_engine/artifacts/vuln_triage_xgb.json")
    print("Saved model to ml_engine/artifacts/vuln_triage_xgb.json")

if __name__ == "__main__":
    train()