import pandas as pd
import xgboost as xgb
from typing import Dict, Any
from ml_engine.feature_extractor import extract_features

class VulnerabilityTriagePredictor:
    def __init__(self, model_path: str = "ml_engine/artifacts/vuln_triage_xgb.json"):
        self.model = xgb.XGBClassifier()
        self.model.load_model(model_path)

    def score_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        features = extract_features(finding)
        df = pd.DataFrame([features])

        # Probability that this finding is a True Positive (0.0 to 1.0)
        tp_prob = float(self.model.predict_proba(df)[0][1])

        severity_weights = {"LOW": 0.25, "MEDIUM": 0.5, "HIGH": 0.85, "CRITICAL": 1.0}
        sev_weight = severity_weights.get(str(finding.get("severity", "MEDIUM")).upper(), 0.5)

        # Weighted AI Confidence Score (0 to 100)
        ai_confidence_score = round((0.7 * tp_prob + 0.3 * (tp_prob * sev_weight)) * 100, 1)

        return {
            **finding,
            "true_positive_probability": round(tp_prob, 4),
            "ai_confidence_score": ai_confidence_score,
            "triage_status": "Likely Real" if tp_prob >= 0.65 else ("Needs Review" if tp_prob >= 0.35 else "Likely False Positive"),
            "extracted_signals": {
                "entropy": round(features["shannon_entropy"], 2),
                "is_test_file": bool(features["is_test_file"]),
                "complexity": features["code_complexity"]
            }
        }