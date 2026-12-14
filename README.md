# BarberSoft — Sistema Web de Gestión para Barbería (Producción)

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Framework-Flask%203-000000?logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/Database-SQLite%20(FK%20%2B%20Indices)-003B57?logo=sqlite&logoColor=white)
![Security](https://img.shields.io/badge/Security-OWASP%20Headers%20%2B%20CSP%20Nonce%20%2B%20CSRF-2E7D32)
![Gunicorn](https://img.shields.io/badge/WSGI-Gunicorn-499848)

**BarberSoft** es una aplicación web completa en **Python (Flask 3 + SQLite + Gunicorn)** diseñada para administrar operaciones diarias de una barbería: agenda de citas con detección de solapamientos, catálogo de servicios, inventario de productos, facturación con comprobantes imprimibles, reportes operativos y control de usuarios por roles. Está endurecida bajo buenas prácticas **OWASP** e incluye herramientas CLI de respaldo y restauración atómica verificada.

---

## Demo en Vivo (Gratis en Render)

- **URL en producción:** https://barbersoft-demo.onrender.com
- **Acceso rápido:** Haz clic en el botón **"Entrar al Demo en 1 Clic"** en la pantalla de inicio de sesión (incluye citas, clientes, barberos, facturas y reportes con datos ficticios listos para explorar).
- **Acceso manual (opcional):** `admin@barbersoft.demo` / `DemoBarber2026!`
- *(Nota: hospedado en plan gratuito de Render; si estuvo inactivo más de 15 minutos, el primer arranque tarda ~30 segundos. El acceso en 1 clic solo se habilita con `BARBERSOFT_DEMO_MODE=true` y permanece desactivado en producción normal).*

![Dashboard de BarberSoft en producción](docs/dashboard_preview.png)

---

## Arquitectura y Características Clave

### Módulos Funcionales
- **Dashboard y Reportes (`/dashboard`, `/reportes`):** indicadores diarios/mensuales, resumen de ingresos, servicios destacados y exportación **CSV** segura (excluyendo siempre contraseñas).
- **Agenda Inteligente de Citas (`/citas`, `/nueva_cita`):** programación y edición de citas con **validación automática de conflictos de horario** por barbero según la duración estimada del servicio, más flujo de estados.
- **Facturación y Comprobantes (`/facturas`, `/nueva_factura`, `/factura/<id>`):** emisión de facturas combinando servicios y productos, actualización transaccional de stock, método de pago y vista de recibo imprimible configurable por variables de entorno.
- **Catálogos con Borrado Lógico y Restauración:** gestión paginada (20 registros/página) de **Barberos**, **Servicios**, **Productos** y **Clientes**, con soporte para desactivar y restaurar registros sin romper integridad referencial.
- **Administración y Roles (`/usuarios`, `/admin/backup`):** control de acceso con decorador `@admin_required`, cambio de roles y descarga directa de respaldos para administradores.

### Ingeniería de Seguridad (OWASP)
- **Cabeceras HTTP endurecidas:** `Content-Security-Policy` con **nonce criptográfico por solicitud** (`script-src 'self' 'nonce-...'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store` en sesiones autenticadas y `Strict-Transport-Security` (HSTS) bajo HTTPS.
- **Protección CSRF global** y cookies de sesión seguras (`HttpOnly`, `SameSite=Lax`, expiración de 8 horas, `Secure` en producción).
- **Rate Limiting de login anti fuerza bruta:** bloqueo persistido en SQLite usando claves **HMAC-SHA256** de IP (sin almacenar IPs en texto plano) compartido entre workers.
- **Gestión segura de credenciales y secretos:** hashing con `werkzeug.security` (`scrypt`/`pbkdf2`), migración automática de contraseñas legadas y `SECRET_KEY` obligatoria por entorno en producción.
- **Observabilidad y Proxy:** soporte para `ProxyFix` (`TRUSTED_PROXY_HOPS`), límite anti-DoS (`MAX_CONTENT_LENGTH = 16 MB`) y métrica `Server-Timing` con alerta de solicitudes lentas (`>= 800 ms`).

### Respaldos y Continuidad Operativa
- **`backup_db.py`:** genera copias consistentes con la API nativa `sqlite3.Connection.backup`, valida integridad con `PRAGMA integrity_check` y aplica rotación automática (retención configurable de 30 días).
- **`restore_db.py`:** exige confirmación explícita (`--confirmar RESTAURAR`), valida el respaldo antes de tocar producción, guarda una copia preventiva del estado actual y sustituye la base atómicamente (`os.replace`).

---

## Estructura del Proyecto

```text
BarberSoft/
├── app.py              # Aplicación Flask principal (rutas, migraciones SQLite, seguridad OWASP)
├── backup_db.py        # CLI de respaldos consistentes con verificación y retención
├── restore_db.py       # CLI de restauración atómica validada
├── DEPLOYMENT.md       # Guía detallada de despliegue en producción y tareas programadas
├── requirements.txt    # Dependencias (Flask, Werkzeug, Gunicorn)
├── .env.example        # Plantilla de variables de entorno
├── static/css/         # Estilos personalizados (barbersoft.css)
└── templates/          # 19 plantillas Jinja2 (dashboard, citas, facturas, reportes, catálogos, paginación)
```

---

## Instalación y Uso Local

```bash
# 1. Crear entorno virtual e instalar dependencias
python -m venv .venv
.venv\Scripts\activate      # En Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# 2. (Opcional) Configurar variables de entorno tomando como base .env.example

# 3. Iniciar la aplicación en desarrollo
python app.py
```

Al ejecutarse por primera vez, `inicializar_db()` crea automáticamente `barbersoft.db` con todas las tablas, índices, claves foráneas (`PRAGMA foreign_keys = ON`) y un catálogo demo inicial de productos y servicios.

> Para despliegue detrás de WSGI (`gunicorn`) + proxy inverso con TLS y automatización de respaldos diarios, consulta [DEPLOYMENT.md](DEPLOYMENT.md).

### Despliegue Rápido con Docker o Render (Gratis)

```bash
docker compose up --build
# Abre http://localhost:8000/login
# Credenciales demo (cuando BARBERSOFT_DEMO_MODE=true): admin@barbersoft.demo / DemoBarber2026!
```

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Dereeck11/BarberSoft)

---

## Autor

**Dereeck Baruc Laínez Castellanos**  
Estudiante de Ingeniería en Computación — Universidad Tecnológica de Honduras (UTH)  
GitHub: [@Dereeck11](https://github.com/Dereeck11)
