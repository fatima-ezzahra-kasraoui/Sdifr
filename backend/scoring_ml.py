"""
Moteur de scoring ML (F3b)
=============================
Charge le modèle entraîné et fournit une fonction pour évaluer le
niveau de risque d'une règle détectée comme anomalie, à partir de
ses attributs (zones, action, service, application...).

Vient enrichir/remplacer la fonction compute_severity() (règles écrites
à la main) par une prédiction apprise sur données.

Amélioration (pistes §2) : l'encodage catégoriel supporte maintenant
deux stratégies, choisies par l'artefact chargé (`encoding_scheme`
sauvegardé dans encoders.joblib par entrainer_modele.py) :
  - "label"  : LabelEncoder (comportement historique, conservé pour
               compatibilité avec un modèle déjà entraîné)
  - "onehot" : OneHotEncoder(handle_unknown="ignore") - features plus
               nombreuses mais importances de variables interprétables
               sans ordre artificiel entre catégories (recommandé,
               voir entrainer_modele.py --encoding onehot)
Ce module s'adapte automatiquement au schéma présent dans l'artefact,
sans changement nécessaire côté appelant (gestionnaire_alertes,
dashboard, twin).

Usage : importé par gestionnaire_alertes.py
"""

import joblib
import pandas as pd
from pathlib import Path

from threat_intel import is_malicious_ip
from actifs_sensibles import is_sensitive_destination

MODEL_PATH = "models/scoring_model.joblib"
ENCODERS_PATH = "models/encoders.joblib"

CATEGORICAL_FEATURES = ["from_zone", "to_zone", "action", "service", "application", "disabled"]
NUMERIC_FEATURES = ["source_any", "destination_any", "source_ip_malicious", "destination_is_sensitive"]

_model = None
_encoders = None


def _load_artifacts():
    global _model, _encoders
    if _model is None or _encoders is None:
        if not Path(MODEL_PATH).exists():
            raise FileNotFoundError(
                f"Modèle introuvable : {MODEL_PATH}. "
                "Lance d'abord : python generer_dataset.py puis python entrainer_modele.py"
            )
        _model = joblib.load(MODEL_PATH)
        _encoders = joblib.load(ENCODERS_PATH)
    return _model, _encoders


def _safe_label_encode(encoder, value: str):
    """Encode une valeur catégorielle avec un LabelEncoder ; retourne un
    code par défaut (0) si la valeur n'a jamais été vue à l'entraînement,
    plutôt que de planter (cas d'une nouvelle valeur de service/application)."""
    if value in encoder.classes_:
        return encoder.transform([value])[0]
    return 0


def _raw_row(rule: dict) -> dict:
    from_zone = rule.get("from_zone") or ["trust"]
    to_zone = rule.get("to_zone") or ["trust"]
    service = rule.get("service") or ["any"]
    application = rule.get("application") or ["any"]
    source = rule.get("source") or ["any"]
    destination = rule.get("destination") or ["any"]

    source_val = source[0] if source else "any"
    destination_val = destination[0] if destination else "any"

    return {
        "from_zone": from_zone[0] if from_zone else "trust",
        "to_zone": to_zone[0] if to_zone else "trust",
        "action": rule.get("action", "allow"),
        "service": service[0] if service else "any",
        "application": application[0] if application else "any",
        "disabled": rule.get("disabled", "no"),
        "source_any": 1 if source_val == "any" else 0,
        "destination_any": 1 if destination_val == "any" else 0,
        "source_ip_malicious": 1 if is_malicious_ip(source_val) else 0,
        "destination_is_sensitive": 1 if is_sensitive_destination(destination_val) else 0,
    }


def rule_to_features(rule: dict) -> pd.DataFrame:
    """Convertit une règle (format issu du connecteur API) en vecteur
    de features exploitable par le modèle, selon le schéma d'encodage
    de l'artefact chargé (label ou one-hot)."""
    _, encoders = _load_artifacts()
    row = _raw_row(rule)
    scheme = encoders.get("_scheme", "label")

    if scheme == "onehot":
        preprocessor = encoders["preprocessor"]
        raw_df = pd.DataFrame([row])[CATEGORICAL_FEATURES + NUMERIC_FEATURES]
        transformed = preprocessor.transform(raw_df)
        if hasattr(transformed, "toarray"):
            transformed = transformed.toarray()
        feature_names = encoders.get("feature_names")
        return pd.DataFrame(transformed, columns=feature_names)

    # Schéma historique : LabelEncoder par colonne
    encoded = {
        "from_zone": _safe_label_encode(encoders["from_zone"], row["from_zone"]),
        "to_zone": _safe_label_encode(encoders["to_zone"], row["to_zone"]),
        "action": _safe_label_encode(encoders["action"], row["action"]),
        "service": _safe_label_encode(encoders["service"], row["service"]),
        "application": _safe_label_encode(encoders["application"], row["application"]),
        "disabled": _safe_label_encode(encoders["disabled"], row["disabled"]),
        "source_any": row["source_any"],
        "destination_any": row["destination_any"],
        "source_ip_malicious": row["source_ip_malicious"],
        "destination_is_sensitive": row["destination_is_sensitive"],
    }
    return pd.DataFrame([encoded])[CATEGORICAL_FEATURES + NUMERIC_FEATURES]


def score_rule(rule: dict) -> dict:
    """Prédit le niveau de risque d'une règle et retourne le label
    prédit ainsi que les probabilités par classe."""
    model, _ = _load_artifacts()
    X = rule_to_features(rule)

    prediction = model.predict(X)[0]
    probabilities = model.predict_proba(X)[0]
    classes = model.classes_

    proba_dict = {cls: round(float(p), 3) for cls, p in zip(classes, probabilities)}
    confidence = round(float(max(probabilities)), 3)

    return {
        "predicted_risk": prediction,
        "confidence": confidence,
        "probabilities": proba_dict,
    }


if __name__ == "__main__":
    test_rules = [
        {"name": "backdoor_test", "from_zone": ["untrust"], "to_zone": ["trust"],
         "action": "allow", "service": ["tcp-3389"], "application": ["rdp"],
         "disabled": "no", "source": ["any"], "destination": ["any"]},
        {"name": "web_normal", "from_zone": ["trust"], "to_zone": ["untrust"],
         "action": "allow", "service": ["service-https"], "application": ["ssl"],
         "disabled": "no", "source": ["any"], "destination": ["any"]},
        {"name": "blocked_rule", "from_zone": ["untrust"], "to_zone": ["trust"],
         "action": "deny", "service": ["any"], "application": ["any"],
         "disabled": "no", "source": ["any"], "destination": ["any"]},
    ]
    for rule in test_rules:
        result = score_rule(rule)
        print(f"Règle '{rule['name']}' :")
        print(f"  -> Risque prédit : {result['predicted_risk']} "
              f"(confiance : {result['confidence']*100:.1f}%)")
        print(f"  -> Détail : {result['probabilities']}\n")
