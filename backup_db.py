"""Crea y rota respaldos coherentes de la base de datos SQLite de BarberSoft."""

import os
import sqlite3
from datetime import datetime, timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "barbersoft.db")
BACKUP_DIR = os.path.abspath(os.environ.get("BARBERSOFT_BACKUP_DIR", os.path.join(BASE_DIR, "backups")))
RETENTION_DAYS = max(1, int(os.environ.get("BARBERSOFT_BACKUP_RETENTION_DAYS", "30")))


def create_backup():
    if not os.path.isfile(DB_PATH):
        raise FileNotFoundError(f"No existe la base de datos: {DB_PATH}")

    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    destination = os.path.join(BACKUP_DIR, f"barbersoft_{stamp}.db")
    source = sqlite3.connect(DB_PATH, timeout=30)
    target = sqlite3.connect(destination)
    try:
        source.backup(target)
        check = target.execute("PRAGMA integrity_check").fetchone()[0]
        if check != "ok":
            raise RuntimeError(f"El respaldo no pasó integrity_check: {check}")
    except Exception:
        target.close()
        source.close()
        if os.path.exists(destination):
            os.remove(destination)
        raise
    else:
        target.close()
        source.close()

    cutoff = datetime.now().timestamp() - timedelta(days=RETENTION_DAYS).total_seconds()
    for entry in os.scandir(BACKUP_DIR):
        if not entry.is_file() or not entry.name.startswith("barbersoft_") or not entry.name.endswith(".db"):
            continue
        if entry.path != destination and entry.stat().st_mtime < cutoff:
            os.remove(entry.path)

    return destination


if __name__ == "__main__":
    print(create_backup())
