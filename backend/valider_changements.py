"""
Validation des changements (action admin)
============================================
Permet à l'administrateur, après revue, d'accepter l'état actuel du
firewall comme nouvelle référence légitime — ce qui arrête les alertes
répétées pour des changements qui sont en fait autorisés.

Usage :
    python valider_changements.py
"""

import json
import shutil
from pathlib import Path
from datetime import datetime

CURRENT_FILE = "snapshots/etat_courant.json"
REFERENCE_FILE = "snapshots/reference.json"
BACKUP_DIR = "snapshots/historique_references"


def main():
    if not Path(CURRENT_FILE).exists():
        print("[X] Pas d'état actuel disponible. Lance d'abord le connecteur ou l'orchestrateur.")
        return

    with open(CURRENT_FILE, "r", encoding="utf-8") as f:
        current = json.load(f)

    print(f"État actuel du firewall : {current['rule_count']} règle(s), "
          f"snapshot du {current['timestamp']}")
    print("\nCeci va remplacer la référence actuelle par cet état.")
    print("Toutes les futures comparaisons se feront à partir de ce nouvel état.\n")

    confirm = input("Confirmer la mise à jour de la référence ? (oui/non) : ").strip().lower()
    if confirm not in ("oui", "o", "yes", "y"):
        print("[i] Annulé, aucune modification.")
        return

    # Sauvegarde l'ancienne référence avant de l'écraser (traçabilité / audit)
    if Path(REFERENCE_FILE).exists():
        Path(BACKUP_DIR).mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = f"{BACKUP_DIR}/reference_{ts}.json"
        shutil.copy(REFERENCE_FILE, backup_path)
        print(f"[+] Ancienne référence archivée : {backup_path}")

    with open(REFERENCE_FILE, "w", encoding="utf-8") as f:
        json.dump(current, f, indent=2, ensure_ascii=False)

    print(f"[+] Nouvelle référence enregistrée ({current['rule_count']} règle(s)).")
    print("[i] Les changements déjà journalisés dans alertes.json ne sont pas effacés "
          "(traçabilité conservée), mais ne seront plus signalés comme anomalies.")


if __name__ == "__main__":
    main()