"""
Entraînement du modèle de scoring ML (F3b)
==============================================
Entraîne un modèle de classification (Random Forest) pour prédire le
niveau de risque d'une règle de pare-feu à partir de ses attributs.

Améliorations apportées (pistes d'amélioration §2 du rapport) :

  1. Validation croisée k-fold (StratifiedKFold, k=5 par défaut) en
     plus du simple split 80/20, pour des métriques plus robustes
     (moyenne + écart-type par fold), moins sensibles au hasard d'un
     split unique.
  2. Encodage catégoriel au choix (--encoding label|onehot) :
       - label  : comportement historique (LabelEncoder), conservé
                  par défaut pour ne pas casser un modèle existant.
       - onehot : OneHotEncoder(handle_unknown="ignore") - pas d'ordre
                  artificiel entre catégories, importances de variables
                  plus interprétables (une colonne par valeur).
  3. Historique de métriques : à chaque entraînement, un enregistrement
     horodaté (accuracy, precision/recall/F1 macro et par classe,
     matrice de confusion, config d'encodage) est ajouté à
     models/metrics_history.json - permet de suivre la dérive du
     modèle dans le temps (ex: si le dataset est régénéré/étendu).
  4. Rappel de la limite de circularité du ground truth (déjà
     documentée dans le README) : ce dataset étant labellisé à partir
     des mêmes règles manuelles que compute_severity(), une vraie
     validation de généralisation nécessiterait un jeu de test annoté
     indépendamment (ex: cas réels vus en production, revus par un
     humain) - non disponible dans ce lab, mentionné explicitement
     dans le rapport plutôt que masqué.

Usage :
    python entrainer_modele.py                       # par défaut : label + k-fold=5
    python entrainer_modele.py --encoding onehot
    python entrainer_modele.py --folds 10
"""

import argparse
import json
from datetime import datetime
from pathlib import Path

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_validate
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, OneHotEncoder
import joblib

DATASET_PATH = "datasets/firewall_rules_dataset.csv"
MODEL_PATH = "models/scoring_model.joblib"
ENCODERS_PATH = "models/encoders.joblib"
METRICS_HISTORY_PATH = "models/metrics_history.json"

CATEGORICAL_FEATURES = ["from_zone", "to_zone", "action", "service", "application", "disabled"]
NUMERIC_FEATURES = ["source_any", "destination_any", "source_ip_malicious", "destination_is_sensitive"]
TARGET = "risk_label"


def load_raw_dataframe() -> pd.DataFrame:
    df = pd.read_csv(DATASET_PATH)
    for col in ["source_ip_malicious", "destination_is_sensitive"]:
        df[col] = df[col].astype(bool).astype(int)
    return df


def prepare_label_encoding(df: pd.DataFrame):
    """Schéma historique : un LabelEncoder par colonne catégorielle."""
    df = df.copy()
    encoders = {"_scheme": "label"}
    for col in CATEGORICAL_FEATURES:
        le = LabelEncoder()
        df[col] = le.fit_transform(df[col])
        encoders[col] = le
    X = df[CATEGORICAL_FEATURES + NUMERIC_FEATURES]
    y = df[TARGET]
    return X, y, encoders


def prepare_onehot_encoding(df: pd.DataFrame):
    """Nouveau schéma recommandé : OneHotEncoder via ColumnTransformer,
    sans introduire d'ordre artificiel entre catégories (contrairement
    à LabelEncoder). Les features numériques passent inchangées."""
    X_raw = df[CATEGORICAL_FEATURES + NUMERIC_FEATURES].copy()
    y = df[TARGET]

    preprocessor = ColumnTransformer(
        transformers=[
            ("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL_FEATURES),
            ("num", "passthrough", NUMERIC_FEATURES),
        ]
    )
    X_transformed = preprocessor.fit_transform(X_raw)

    cat_feature_names = list(
        preprocessor.named_transformers_["cat"].get_feature_names_out(CATEGORICAL_FEATURES)
    )
    feature_names = cat_feature_names + NUMERIC_FEATURES

    X = pd.DataFrame(
        X_transformed.toarray() if hasattr(X_transformed, "toarray") else X_transformed,
        columns=feature_names,
    )
    encoders = {"_scheme": "onehot", "preprocessor": preprocessor, "feature_names": feature_names}
    return X, y, encoders


def run_kfold_cross_validation(X, y, k: int) -> dict:
    """Validation croisée stratifiée : donne une estimation plus robuste
    que le simple split 80/20 (moyenne +/- écart-type sur k plis)."""
    skf = StratifiedKFold(n_splits=k, shuffle=True, random_state=42)
    model = RandomForestClassifier(
        n_estimators=200, max_depth=10, class_weight="balanced", random_state=42,
    )
    scoring = ["accuracy", "f1_macro", "precision_macro", "recall_macro"]
    scores = cross_validate(model, X, y, cv=skf, scoring=scoring)

    summary = {}
    for metric in scoring:
        values = scores[f"test_{metric}"]
        summary[metric] = {"mean": round(float(values.mean()), 4), "std": round(float(values.std()), 4)}

    print(f"=== Validation croisée stratifiée ({k}-fold) ===")
    for metric, stats in summary.items():
        print(f"  {metric:18s} : {stats['mean']:.4f} (+/- {stats['std']:.4f})")
    return summary


def train_final_model(X, y):
    """Entraîne le modèle final sur un split 80/20 (pour le rapport de
    classification détaillé et la matrice de confusion), après que la
    validation croisée ci-dessus a déjà donné une estimation robuste
    de la performance générale."""
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=200, max_depth=10, class_weight="balanced", random_state=42,
    )
    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)

    report_dict = classification_report(y_test, y_pred, output_dict=True, zero_division=0)
    report_text = classification_report(y_test, y_pred, zero_division=0)
    print("=== Rapport de classification (split 80/20) ===")
    print(report_text)

    labels = sorted(y.unique())
    cm = confusion_matrix(y_test, y_pred, labels=labels)
    cm_df = pd.DataFrame(cm, index=labels, columns=labels)
    print("=== Matrice de confusion ===")
    print(cm_df)

    importances = pd.Series(model.feature_importances_, index=X.columns).sort_values(ascending=False)
    print("\n=== Importance des variables ===")
    print(importances)

    accuracy = round(float(accuracy_score(y_test, y_pred)), 4)

    return model, {
        "accuracy": accuracy,
        "classification_report": report_dict,
        "confusion_matrix": {"labels": labels, "matrix": cm.tolist()},
        "feature_importances": importances.round(4).to_dict(),
    }


def append_metrics_history(entry: dict) -> None:
    """Persiste ce run dans models/metrics_history.json (append), pour
    permettre de suivre l'évolution du modèle dans le temps (drift) -
    piste d'amélioration §2 du rapport."""
    Path(METRICS_HISTORY_PATH).parent.mkdir(parents=True, exist_ok=True)
    history = []
    if Path(METRICS_HISTORY_PATH).exists():
        try:
            history = json.loads(Path(METRICS_HISTORY_PATH).read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            history = []
    history.append(entry)
    Path(METRICS_HISTORY_PATH).write_text(
        json.dumps(history, indent=2, ensure_ascii=False), encoding="utf-8"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Entraînement du modèle de scoring ML (F3b)")
    parser.add_argument("--encoding", choices=["label", "onehot"], default="label",
                         help="Stratégie d'encodage catégoriel (défaut: label, compatible avec l'existant)")
    parser.add_argument("--folds", type=int, default=5, help="Nombre de plis pour la validation croisée")
    args = parser.parse_args()

    if not Path(DATASET_PATH).exists():
        print(f"[X] Dataset introuvable : {DATASET_PATH}")
        print("[i] Lance d'abord : python generer_dataset.py")
        raise SystemExit(1)

    print(f"[*] Chargement et préparation des données (encodage={args.encoding})...")
    df = load_raw_dataframe()
    if args.encoding == "onehot":
        X, y, encoders = prepare_onehot_encoding(df)
    else:
        X, y, encoders = prepare_label_encoding(df)

    print(f"[*] {len(X)} exemples, {X.shape[1]} feature(s).\n")

    cv_summary = run_kfold_cross_validation(X, y, k=args.folds)
    print()
    model, final_metrics = train_final_model(X, y)

    Path(MODEL_PATH).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    joblib.dump(encoders, ENCODERS_PATH)
    print(f"\n[+] Modèle sauvegardé : {MODEL_PATH}")
    print(f"[+] Encodeurs sauvegardés : {ENCODERS_PATH} (schéma: {args.encoding})")

    append_metrics_history({
        "trained_at": datetime.now().isoformat(timespec="seconds"),
        "encoding": args.encoding,
        "n_samples": len(X),
        "n_features": int(X.shape[1]),
        "cross_validation": {"folds": args.folds, **cv_summary},
        "holdout_split": final_metrics,
    })
    print(f"[+] Historique de métriques mis à jour : {METRICS_HISTORY_PATH}")
    print(
        "\n[!] Rappel (limite connue) : ce dataset est labellisé à partir des mêmes "
        "règles manuelles que compute_severity() - le modèle apprend donc à généraliser "
        "ces règles plutôt qu'à découvrir un signal totalement indépendant. Une vraie "
        "validation de généralisation nécessiterait un jeu de test annoté séparément."
    )


if __name__ == "__main__":
    main()
