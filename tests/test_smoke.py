"""Pruebas automatizadas de humo, seguridad OWASP, modo demo y respaldo/restauración para BarberSoft."""

import os
import re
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


def extract_csrf_token(html_text):
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    if not match:
        raise AssertionError("No se encontró csrf_token en el HTML renderizado.")
    return match.group(1)


class BarberSoftSmokeTests(unittest.TestCase):
    def setUp(self):
        self.client = barbersoft_app.app.test_client()

    def test_login_page_and_owasp_headers(self):
        prev = os.environ.pop("BARBERSOFT_DEMO_MODE", None)
        try:
            response = self.client.get("/login")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertIn("nonce-", response.headers.get("Content-Security-Policy", ""))
            self.assertIn("Server-Timing", response.headers)
            self.assertIn("strict-origin-when-cross-origin", response.headers.get("Referrer-Policy", ""))
            self.assertNotIn("demoInstantLoginBtn", response.get_data(as_text=True))
        finally:
            if prev is not None:
                os.environ["BARBERSOFT_DEMO_MODE"] = prev

    def test_csrf_blocks_unauthenticated_post_without_token(self):
        response = self.client.post("/login", data={"correo": "test@example.com", "contraseña": "invalid"})
        self.assertEqual(response.status_code, 400)

    def test_protected_routes_require_login(self):
        response = self.client.get("/dashboard")
        self.assertIn(response.status_code, (302, 401))

    def test_demo_login_disabled_by_default(self):
        prev = os.environ.pop("BARBERSOFT_DEMO_MODE", None)
        try:
            login_page = self.client.get("/login")
            token = extract_csrf_token(login_page.get_data(as_text=True))
            response = self.client.post("/demo-login", data={"csrf_token": token})
            self.assertEqual(response.status_code, 404)
        finally:
            if prev is not None:
                os.environ["BARBERSOFT_DEMO_MODE"] = prev

    def test_demo_mode_one_click_login_rich_seed_and_protection(self):
        prev_demo = os.environ.get("BARBERSOFT_DEMO_MODE")
        orig_db = barbersoft_app.DB_PATH
        with tempfile.TemporaryDirectory(prefix="barbersoft_demo_test_") as tmp_dir:
            barbersoft_app.DB_PATH = os.path.join(tmp_dir, "demo_test.db")
            os.environ["BARBERSOFT_DEMO_MODE"] = "true"
            try:
                barbersoft_app.inicializar_db()
                client = barbersoft_app.app.test_client()

                # /login muestra el acceso demo en 1 clic
                login_resp = client.get("/login")
                self.assertEqual(login_resp.status_code, 200)
                login_html = login_resp.get_data(as_text=True)
                self.assertIn("demoInstantLoginBtn", login_html)
                token = extract_csrf_token(login_html)

                # Sin token CSRF debe bloquearse incluso en modo demo
                no_csrf = client.post("/demo-login")
                self.assertEqual(no_csrf.status_code, 400)

                # Acceso en 1 clic con CSRF redirige al dashboard con datos ficticios
                demo_resp = client.post("/demo-login", data={"csrf_token": token}, follow_redirects=True)
                self.assertEqual(demo_resp.status_code, 200)
                dash_html = demo_resp.get_data(as_text=True)
                self.assertIn("Modo Demo Público", dash_html)
                self.assertIn("Carlos Mendoza", dash_html)

                # Verificar que todos los apartados clave respondan 200 OK
                for route in (
                    "/dashboard",
                    "/clientes",
                    "/nuevo_cliente",
                    "/barberos",
                    "/barberos?archivados=1",
                    "/nuevo_barbero",
                    "/servicios",
                    "/servicios?archivados=1",
                    "/nuevo_servicio",
                    "/productos",
                    "/productos?archivados=1",
                    "/nuevo_producto",
                    "/citas",
                    "/nueva_cita",
                    "/facturas",
                    "/nueva_factura",
                    "/factura/1",
                    "/reportes",
                    "/usuarios",
                    "/admin/exportar/clientes.csv",
                    "/admin/exportar/barberos.csv",
                    "/admin/exportar/servicios.csv",
                    "/admin/exportar/productos.csv",
                    "/admin/exportar/citas.csv",
                    "/admin/exportar/facturas.csv",
                    "/admin/backup",
                ):
                    r = client.get(route)
                    self.assertEqual(r.status_code, 200, f"Ruta falló en modo demo: {route}")
                    r.close()

                # Verificar protección de la cuenta demo principal contra edición
                conn = barbersoft_app.conectar_db()
                admin_id = conn.execute(
                    "SELECT id_cliente FROM clientes WHERE correo = ?",
                    (barbersoft_app.DEMO_ADMIN_EMAIL,),
                ).fetchone()["id_cliente"]
                conn.close()

                clientes_html = client.get("/clientes").get_data(as_text=True)
                fresh_token = extract_csrf_token(clientes_html)
                edit_resp = client.post(
                    f"/editar_cliente/{admin_id}",
                    data={
                        "csrf_token": fresh_token,
                        "nombre_completo": "Intruso",
                        "telefono": "0000",
                        "correo": "hacker@example.com",
                    },
                    follow_redirects=True,
                )
                self.assertEqual(edit_resp.status_code, 200)
                conn = barbersoft_app.conectar_db()
                still_admin = conn.execute(
                    "SELECT correo, rol FROM clientes WHERE id_cliente = ?",
                    (admin_id,),
                ).fetchone()
                conn.close()
                self.assertEqual(still_admin["correo"], barbersoft_app.DEMO_ADMIN_EMAIL)
                self.assertEqual(still_admin["rol"], "admin")
            finally:
                barbersoft_app.DB_PATH = orig_db
                if prev_demo is None:
                    os.environ.pop("BARBERSOFT_DEMO_MODE", None)
                else:
                    os.environ["BARBERSOFT_DEMO_MODE"] = prev_demo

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
