"""Restaura un respaldo validado tras confirmar explícitamente la operación."""

import argparse
import os
import sqlite3
import tempfile

from backup_db import DB_PATH, create_backup


def restore(backup_path):
    backup_path = os.path.abspath(backup_path)
    if not os.path.isfile(backup_path):
        raise FileNotFoundError(f"No existe el respaldo: {backup_path}")
    check_db = sqlite3.connect(f"file:{backup_path}?mode=ro", uri=True)
    try:
        integrity = check_db.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise RuntimeError(f"El respaldo está dañado: {integrity}")
    finally:
        check_db.close()

    before_restore = create_backup()
    descriptor, staged_path = tempfile.mkstemp(prefix="barbersoft-restaurar-", suffix=".db", dir=os.path.dirname(DB_PATH))
    os.close(descriptor)
    try:
        source = sqlite3.connect(f"file:{backup_path}?mode=ro", uri=True)
        target = sqlite3.connect(staged_path)
        try:
            source.backup(target)
            integrity = target.execute("PRAGMA integrity_check").fetchone()[0]
            if integrity != "ok":
                raise RuntimeError(f"La copia preparada está dañada: {integrity}")
        finally:
            target.close()
            source.close()
        os.replace(staged_path, DB_PATH)
    finally:
        if os.path.exists(staged_path):
            os.remove(staged_path)
    return before_restore


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("respaldo", help="Ruta al archivo .db que se restaurará")
    parser.add_argument("--confirmar", required=True, choices=["RESTAURAR"], help="Confirma la sustitución de los datos actuales")
    args = parser.parse_args()
    preserved = restore(args.respaldo)
    print(f"Restauración completada. Datos previos preservados en: {preserved}")
