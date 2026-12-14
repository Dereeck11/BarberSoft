"""Pruebas automatizadas de humo, seguridad OWASP y respaldo/restauración para BarberSoft."""

import os
import sys
import tempfile
import unittest

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

os.environ.setdefault("APP_ENV", "development")

import app as barbersoft_app  # noqa: E402
import backup_db  # noqa: E402
import restore_db  # noqa: E402


class BarberSoftSmokeTests(unittest.TestCase):
    def setUp(self):
        self.client = barbersoft_app.app.test_client()

    def test_login_page_and_owasp_headers(self):
        response = self.client.get("/login")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("nonce-", response.headers.get("Content-Security-Policy", ""))
        self.assertIn("Server-Timing", response.headers)
        self.assertIn("strict-origin-when-cross-origin", response.headers.get("Referrer-Policy", ""))

    def test_csrf_blocks_unauthenticated_post_without_token(self):
        response = self.client.post("/login", data={"correo": "test@example.com", "contraseña": "invalid"})
        self.assertEqual(response.status_code, 400)

    def test_protected_routes_require_login(self):
        response = self.client.get("/dashboard")
        self.assertIn(response.status_code, (302, 401))

    def test_backup_and_restore_integrity(self):
        with tempfile.TemporaryDirectory(prefix="barbersoft_ci_backups_") as tmp_dir:
            orig_dir = backup_db.BACKUP_DIR
            backup_db.BACKUP_DIR = tmp_dir
            try:
                backup_path = backup_db.create_backup()
                self.assertTrue(os.path.isfile(backup_path))
                preserved = restore_db.restore(backup_path)
                self.assertTrue(os.path.isfile(preserved))
            finally:
                backup_db.BACKUP_DIR = orig_dir


if __name__ == "__main__":
    unittest.main()
