"""
Configuration du logging structuré (F-eng)
=============================================
Remplace les print() dispersés par le module `logging` standard :
niveaux (DEBUG/INFO/WARNING/ERROR), horodatage cohérent, rotation de
fichiers pour éviter une croissance infinie des logs, et une sortie
console lisible pendant le développement / la démo.

Usage :
    from logging_config import setup_logging
    setup_logging()  # à appeler une seule fois, au démarrage du process

    import logging
    logger = logging.getLogger(__name__)
    logger.info("message")
"""

import logging
import logging.handlers
import os
import sys
from pathlib import Path

LOG_DIR = Path(os.environ.get("SDIFR_LOG_DIR", "logs"))
LOG_FILE = LOG_DIR / "sdifr.log"
MAX_BYTES = 5 * 1024 * 1024  # 5 Mo par fichier
BACKUP_COUNT = 5             # 5 fichiers d'historique conservés (rotation)

_configured = False


class _RedactSecretsFilter(logging.Filter):
    """Filet de sécurité supplémentaire : si un message de log contient
    accidentellement un mot de passe (ex: variable mal nommée dans un
    f-string), on masque toute valeur suivant 'password=' ou
    'PA_PASSWORD='. Ne remplace pas la vigilance au moment d'écrire le
    log, mais réduit le risque d'exposition dans les fichiers de logs
    partagés/archivés."""

    _MARKERS = ("password=", "PA_PASSWORD=", "api_key=", "key=")

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            return True
        for marker in self._MARKERS:
            if marker in msg:
                record.msg = msg.split(marker)[0] + marker + "***redacted***"
                record.args = ()
        return True


def setup_logging(level: str | None = None) -> None:
    global _configured
    if _configured:
        return

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    level_name = (level or os.environ.get("SDIFR_LOG_LEVEL", "INFO")).upper()
    log_level = getattr(logging, level_name, logging.INFO)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = logging.handlers.RotatingFileHandler(
        LOG_FILE, maxBytes=MAX_BYTES, backupCount=BACKUP_COUNT, encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    file_handler.addFilter(_RedactSecretsFilter())

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    console_handler.addFilter(_RedactSecretsFilter())

    root = logging.getLogger()
    root.setLevel(log_level)
    root.handlers.clear()
    root.addHandler(file_handler)
    root.addHandler(console_handler)

    # Les librairies HTTP tierces sont très bavardes en DEBUG ; on les
    # garde en WARNING pour ne pas noyer les logs applicatifs.
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)

    _configured = True
