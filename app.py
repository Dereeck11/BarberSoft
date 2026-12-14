import os
import sys
import re
import csv
import io
import secrets
import hmac
import hashlib
import time
import math
import sqlite3
import tempfile
from urllib.parse import urlsplit
from datetime import datetime, timedelta
from functools import wraps
from werkzeug.middleware.proxy_fix import ProxyFix

from flask import (
    Flask, render_template, request, redirect, url_for, g,
    session, flash, abort, jsonify, send_file, Response
)
from werkzeug.security import generate_password_hash, check_password_hash

# ==============================================================================
# CONFIGURACIÓN DE LA APLICACIÓN Y SEGURIDAD
# ==============================================================================
app = Flask(__name__)

# En producción la clave debe ser estable entre reinicios y compartida entre workers.
APP_ENV = os.environ.get('APP_ENV', os.environ.get('FLASK_ENV', 'development')).strip().lower()
IS_PRODUCTION = APP_ENV == 'production'
IS_DEVELOPMENT = not IS_PRODUCTION
SECRET_KEY = os.environ.get('SECRET_KEY')
if IS_PRODUCTION and not SECRET_KEY:
    raise RuntimeError('SECRET_KEY es obligatorio cuando APP_ENV=production.')
if not SECRET_KEY:
    local_data = os.environ.get('LOCALAPPDATA', os.path.join(os.path.expanduser('~'), '.local', 'share'))
    local_secret_dir = os.path.join(local_data, 'BarberSoft')
    os.makedirs(local_secret_dir, exist_ok=True)
    local_secret_path = os.path.join(local_secret_dir, 'dev_secret_key')
    try:
        with open(local_secret_path, 'x', encoding='utf-8') as secret_file:
            secret_file.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    with open(local_secret_path, 'r', encoding='utf-8') as secret_file:
        SECRET_KEY = secret_file.read().strip()
app.secret_key = SECRET_KEY

def env_flag(name, default=False):
    return os.environ.get(name, str(default)).strip().lower() in ('true', '1', 'yes', 'on')

# Confía cabeceras de esquema/IP solo cuando se declara un proxy inverso conocido.
try:
    TRUSTED_PROXY_HOPS = int(os.environ.get('TRUSTED_PROXY_HOPS', '0'))
except ValueError as exc:
    raise RuntimeError('TRUSTED_PROXY_HOPS debe ser un entero no negativo.') from exc
if TRUSTED_PROXY_HOPS < 0:
    raise RuntimeError('TRUSTED_PROXY_HOPS debe ser un entero no negativo.')
if TRUSTED_PROXY_HOPS:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=TRUSTED_PROXY_HOPS, x_proto=TRUSTED_PROXY_HOPS)

# Configuración de cookies de sesión seguras y recarga automática
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_COOKIE_SECURE=env_flag('SESSION_COOKIE_SECURE', IS_PRODUCTION),
    MAX_CONTENT_LENGTH=16 * 1024 * 1024,  # Máximo 16MB de carga para DoS
    TEMPLATES_AUTO_RELOAD=IS_DEVELOPMENT,
    SEND_FILE_MAX_AGE_DEFAULT=(timedelta(days=365) if IS_PRODUCTION else 0)
)
APP_CURRENCY_SYMBOL = os.environ.get('APP_CURRENCY_SYMBOL', '$').strip() or '$'
BUSINESS_NAME = os.environ.get('BUSINESS_NAME', 'BarberSoft').strip() or 'BarberSoft'
BUSINESS_ADDRESS = os.environ.get('BUSINESS_ADDRESS', '').strip()
BUSINESS_PHONE = os.environ.get('BUSINESS_PHONE', '').strip()
DEMO_ADMIN_EMAIL = 'admin@barbersoft.demo'

def is_demo_mode():
    return env_flag('BARBERSOFT_DEMO_MODE', False)

def get_demo_password():
    return os.environ.get('BARBERSOFT_DEMO_PASSWORD', 'DemoBarber2026!')

# ==============================================================================
# CONEXIÓN Y GESTIÓN DE BASE DE DATOS SQLITE
# ==============================================================================
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, 'barbersoft.db')

def conectar_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000;")
    # Habilitar claves foráneas estrictas en SQLite para asegurar la integridad referencial
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def inicializar_db():
    """Inicializa tablas ausentes, ejecuta migraciones y hashea contraseñas planas existentes."""
    conn = conectar_db()
    conn.isolation_level = None
    cursor = conn.cursor()
    cursor.execute("BEGIN IMMEDIATE")
    
    # 1. Tabla de Clientes
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS clientes (
            id_cliente INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre_completo TEXT NOT NULL,
            telefono TEXT,
            correo TEXT UNIQUE NOT NULL,
            contraseña TEXT NOT NULL,
            rol TEXT NOT NULL DEFAULT 'cliente'
        )
    """)

    # Las cuentas de cliente no reciben permisos administrativos por defecto.
    cursor.execute("PRAGMA table_info(clientes)")
    columnas_clientes = [col['name'] for col in cursor.fetchall()]
    if 'rol' not in columnas_clientes:
        cursor.execute("ALTER TABLE clientes ADD COLUMN rol TEXT NOT NULL DEFAULT 'cliente'")

    # 2. Tabla de Barberos
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS barberos (
            id_barbero INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre_barbero TEXT NOT NULL,
            especialidad TEXT,
            activo INTEGER NOT NULL DEFAULT 1
        )
    """)

    # 3. Tabla de Servicios
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS servicios (
            id_servicio INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre_servicio TEXT NOT NULL,
            precio REAL NOT NULL,
            tiempo_estimado TEXT,
            activo INTEGER NOT NULL DEFAULT 1
        )
    """)

    # 4. Tabla de Citas
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS citas (
            id_cita INTEGER PRIMARY KEY AUTOINCREMENT,
            id_cliente INTEGER,
            id_barbero INTEGER,
            id_servicio INTEGER,
            fecha_hora TEXT NOT NULL,
            estado TEXT NOT NULL DEFAULT 'programada',
            FOREIGN KEY (id_cliente) REFERENCES clientes (id_cliente) ON DELETE CASCADE,
            FOREIGN KEY (id_barbero) REFERENCES barberos (id_barbero) ON DELETE SET NULL,
            FOREIGN KEY (id_servicio) REFERENCES servicios (id_servicio) ON DELETE SET NULL
        )
    """)

    # 5. Tabla de Facturas
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS facturas (
            id_factura INTEGER PRIMARY KEY AUTOINCREMENT,
            id_cliente INTEGER,
            id_servicio INTEGER,
            total_pagar REAL NOT NULL,
            metodo_pago TEXT DEFAULT 'Efectivo',
            fecha_emision TEXT DEFAULT CURRENT_TIMESTAMP,
            estado TEXT NOT NULL DEFAULT 'pagada',
            precio_servicio REAL,
            nombre_servicio TEXT,
            FOREIGN KEY (id_cliente) REFERENCES clientes (id_cliente) ON DELETE CASCADE,
            FOREIGN KEY (id_servicio) REFERENCES servicios (id_servicio) ON DELETE SET NULL
        )
    """)

    cursor.execute("PRAGMA table_info(citas)")
    columnas_citas = [col['name'] for col in cursor.fetchall()]
    if 'estado' not in columnas_citas:
        cursor.execute("ALTER TABLE citas ADD COLUMN estado TEXT NOT NULL DEFAULT 'programada'")

    cursor.execute("PRAGMA table_info(facturas)")
    columnas_facturas = [col['name'] for col in cursor.fetchall()]
    if 'estado' not in columnas_facturas:
        cursor.execute("ALTER TABLE facturas ADD COLUMN estado TEXT NOT NULL DEFAULT 'pagada'")
    if 'precio_servicio' not in columnas_facturas:
        cursor.execute("ALTER TABLE facturas ADD COLUMN precio_servicio REAL")
    if 'nombre_servicio' not in columnas_facturas:
        cursor.execute("ALTER TABLE facturas ADD COLUMN nombre_servicio TEXT")

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS factura_productos (
            id_linea INTEGER PRIMARY KEY AUTOINCREMENT,
            id_factura INTEGER NOT NULL,
            id_producto INTEGER,
            nombre_producto TEXT NOT NULL,
            cantidad INTEGER NOT NULL CHECK (cantidad > 0),
            precio_unitario REAL NOT NULL CHECK (precio_unitario >= 0),
            FOREIGN KEY (id_factura) REFERENCES facturas (id_factura) ON DELETE CASCADE,
            FOREIGN KEY (id_producto) REFERENCES productos (id_producto) ON DELETE SET NULL
        )
    """)

    # 6. Tabla de Productos (Inventario)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS productos (
            id_producto INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre_producto TEXT NOT NULL,
            precio_venta REAL NOT NULL,
            stock INTEGER NOT NULL DEFAULT 0,
            categoria TEXT DEFAULT 'General',
            descripcion TEXT,
            activo INTEGER NOT NULL DEFAULT 1
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS intentos_login (
            huella_ip TEXT PRIMARY KEY,
            intentos INTEGER NOT NULL DEFAULT 0,
            bloqueado_hasta REAL NOT NULL DEFAULT 0,
            ultimo_intento REAL NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS auditoria_roles (
            id_cambio INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_id INTEGER,
            usuario_id INTEGER,
            rol_anterior TEXT NOT NULL,
            rol_nuevo TEXT NOT NULL,
            fecha_cambio TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (actor_id) REFERENCES clientes (id_cliente) ON DELETE SET NULL,
            FOREIGN KEY (usuario_id) REFERENCES clientes (id_cliente) ON DELETE SET NULL
        )
    """)

    cursor.execute("CREATE INDEX IF NOT EXISTS idx_citas_barbero_fecha_estado ON citas (id_barbero, fecha_hora, estado)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_citas_fecha_estado ON citas (fecha_hora, estado)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_facturas_estado_fecha ON facturas (estado, fecha_emision)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_factura_productos_factura ON factura_productos (id_factura)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_productos_nombre ON productos (nombre_producto COLLATE NOCASE)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_clientes_nombre ON clientes (nombre_completo COLLATE NOCASE)")

    for table_name, flag_name in (('barberos', 'activo'), ('servicios', 'activo'), ('productos', 'activo')):
        cursor.execute(f"PRAGMA table_info({table_name})")
        column_names = [col['name'] for col in cursor.fetchall()]
        if flag_name not in column_names:
            cursor.execute(f"ALTER TABLE {table_name} ADD COLUMN {flag_name} INTEGER NOT NULL DEFAULT 1")

    cursor.execute("CREATE INDEX IF NOT EXISTS idx_productos_activo_nombre ON productos (activo, nombre_producto COLLATE NOCASE)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_servicios_activo_nombre ON servicios (activo, nombre_servicio COLLATE NOCASE)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_barberos_activo_nombre ON barberos (activo, nombre_barbero COLLATE NOCASE)")

    # Migración de columnas adicionales en facturas si la tabla ya existía
    cursor.execute("PRAGMA table_info(facturas)")
    columnas_facturas = [col['name'] for col in cursor.fetchall()]
    if 'id_servicio' not in columnas_facturas:
        try:
            cursor.execute("ALTER TABLE facturas ADD COLUMN id_servicio INTEGER REFERENCES servicios(id_servicio)")
        except Exception:
            pass
    if 'metodo_pago' not in columnas_facturas:
        try:
            cursor.execute("ALTER TABLE facturas ADD COLUMN metodo_pago TEXT DEFAULT 'Efectivo'")
        except Exception:
            pass

    # Migración de Seguridad: Hashear contraseñas en texto plano preexistentes
    cursor.execute("SELECT id_cliente, contraseña FROM clientes")
    clientes = cursor.fetchall()
    for c in clientes:
        pwd = c['contraseña']
        if not (pwd.startswith('scrypt:') or pwd.startswith('pbkdf2:')):
            hashed = generate_password_hash(pwd)
            cursor.execute("UPDATE clientes SET contraseña = ? WHERE id_cliente = ?", (hashed, c['id_cliente']))

    # Sembrar productos iniciales si el inventario está vacío
    is_lempira = APP_CURRENCY_SYMBOL.upper().startswith('L')
    cursor.execute("SELECT COUNT(*) as count FROM productos")
    if cursor.fetchone()['count'] == 0:
        productos_demo = [
            ('Pomada Mate Fijación Fuerte', 220.00 if is_lempira else 15.00, 30, 'Cabello', 'Fijación de larga duración con acabado natural mate sin brillo.'),
            ('Aceite para Barba de Cedro & Eucalipto', 310.00 if is_lempira else 22.50, 18, 'Barba', 'Hidrata profundamente la piel y suaviza el vello facial.'),
            ('Aftershave Bálsamo Calmante', 260.00 if is_lempira else 18.00, 15, 'Afeitado', 'Alivia la irritación y refresca la piel tras el afeitado.'),
            ('Champú Refrescante Árbol de Té', 290.00 if is_lempira else 20.00, 22, 'Cabello', 'Limpia en profundidad y purifica el cuero cabelludo.'),
            ('Cera en Polvo Voluminizadora', 240.00 if is_lempira else 16.50, 12, 'Cabello', 'Aporta volumen instantáneo, ligereza y textura.')
        ]
        cursor.executemany(
            "INSERT INTO productos (nombre_producto, precio_venta, stock, categoria, descripcion) VALUES (?, ?, ?, ?, ?)",
            productos_demo
        )

    # Sembrar servicios iniciales si la tabla está vacía
    cursor.execute("SELECT COUNT(*) as count FROM servicios")
    if cursor.fetchone()['count'] == 0:
        servicios_demo = [
            ('Corte Clásico Caballero', 180.00 if is_lempira else 15.00, '30 min'),
            ('Corte Degradado VIP (Fade)', 250.00 if is_lempira else 20.00, '40 min'),
            ('Arreglo de Barba Tradicional con Toalla Caliente', 150.00 if is_lempira else 12.00, '25 min'),
            ('Combo Imperial (Corte + Barba + Masaje Facial)', 420.00 if is_lempira else 30.00, '60 min')
        ]
        cursor.executemany(
            "INSERT INTO servicios (nombre_servicio, precio, tiempo_estimado) VALUES (?, ?, ?)",
            servicios_demo
        )

    # Modo demostración opcional (Docker / nube pública): siembra entorno completo con datos ficticios
    if is_demo_mode():
        demo_pwd_hash = generate_password_hash(get_demo_password())
        cursor.execute("SELECT id_cliente FROM clientes WHERE correo = ?", (DEMO_ADMIN_EMAIL,))
        admin_row = cursor.fetchone()
        if not admin_row:
            cursor.execute(
                "INSERT INTO clientes (nombre_completo, telefono, correo, contraseña, rol) VALUES (?, ?, ?, ?, ?)",
                ('Administrador Demo', '+504 2200-0000', DEMO_ADMIN_EMAIL, demo_pwd_hash, 'admin')
            )
            admin_id = cursor.lastrowid
        else:
            admin_id = admin_row['id_cliente']

        clientes_ficticios = [
            ('Carlos Mendoza', '+504 9000-0101', 'carlos.mendoza@barbersoft.demo'),
            ('Andrés Castillo', '+504 9000-0102', 'andres.castillo@barbersoft.demo'),
            ('Diego Morales', '+504 9000-0103', 'diego.morales@barbersoft.demo'),
            ('Javier Zelaya', '+504 9000-0104', 'javier.zelaya@barbersoft.demo'),
            ('Fernando Mejía', '+504 9000-0105', 'fernando.mejia@barbersoft.demo'),
            ('Sebastián Reyes', '+504 9000-0106', 'sebastian.reyes@barbersoft.demo'),
        ]
        cursor.execute("SELECT COUNT(*) as count FROM clientes WHERE rol = 'cliente'")
        if cursor.fetchone()['count'] < 3:
            for nombre, telefono, correo in clientes_ficticios:
                cursor.execute(
                    "INSERT OR IGNORE INTO clientes (nombre_completo, telefono, correo, contraseña, rol) VALUES (?, ?, ?, ?, 'cliente')",
                    (nombre, telefono, correo, demo_pwd_hash)
                )

        cursor.execute("SELECT COUNT(*) as count FROM barberos")
        if cursor.fetchone()['count'] == 0:
            cursor.executemany(
                "INSERT INTO barberos (nombre_barbero, especialidad) VALUES (?, ?)",
                [
                    ('Mateo Cruz', 'Fade & Barba Clásica'),
                    ('Luis Hernández', 'Corte Ejecutivo & Diseño'),
                    ('Gabriel Ramos', 'Navaja Tradicional & Toalla Caliente'),
                    ('Alejandro Pineda', 'Estilismo Moderno & Textura')
                ]
            )

        # Sembrar citas ficticias realistas (hoy, mañana y ayer) si no hay citas
        cursor.execute("SELECT COUNT(*) as count FROM citas")
        if cursor.fetchone()['count'] == 0:
            client_ids = [r['id_cliente'] for r in cursor.execute(
                "SELECT id_cliente FROM clientes WHERE rol = 'cliente' ORDER BY id_cliente ASC"
            ).fetchall()]
            barber_ids = [r['id_barbero'] for r in cursor.execute(
                "SELECT id_barbero FROM barberos WHERE activo = 1 ORDER BY id_barbero ASC"
            ).fetchall()]
            service_ids = [r['id_servicio'] for r in cursor.execute(
                "SELECT id_servicio FROM servicios WHERE activo = 1 ORDER BY id_servicio ASC"
            ).fetchall()]
            if client_ids and barber_ids and service_ids:
                now_day = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
                citas_seed = [
                    (client_ids[0 % len(client_ids)], barber_ids[0 % len(barber_ids)], service_ids[1 % len(service_ids)], (now_day - timedelta(days=1) + timedelta(hours=16)).isoformat(timespec='minutes'), 'completada'),
                    (client_ids[1 % len(client_ids)], barber_ids[1 % len(barber_ids)], service_ids[3 % len(service_ids)], (now_day + timedelta(hours=9, minutes=30)).isoformat(timespec='minutes'), 'completada'),
                    (client_ids[2 % len(client_ids)], barber_ids[0 % len(barber_ids)], service_ids[1 % len(service_ids)], (now_day + timedelta(hours=11)).isoformat(timespec='minutes'), 'confirmada'),
                    (client_ids[3 % len(client_ids)], barber_ids[2 % len(barber_ids)], service_ids[0 % len(service_ids)], (now_day + timedelta(hours=14, minutes=30)).isoformat(timespec='minutes'), 'confirmada'),
                    (client_ids[4 % len(client_ids)], barber_ids[3 % len(barber_ids)], service_ids[2 % len(service_ids)], (now_day + timedelta(hours=16)).isoformat(timespec='minutes'), 'programada'),
                    (client_ids[5 % len(client_ids)], barber_ids[1 % len(barber_ids)], service_ids[3 % len(service_ids)], (now_day + timedelta(days=1, hours=10)).isoformat(timespec='minutes'), 'confirmada'),
                    (client_ids[0 % len(client_ids)], barber_ids[0 % len(barber_ids)], service_ids[0 % len(service_ids)], (now_day + timedelta(days=1, hours=15)).isoformat(timespec='minutes'), 'programada'),
                ]
                cursor.executemany(
                    "INSERT INTO citas (id_cliente, id_barbero, id_servicio, fecha_hora, estado) VALUES (?, ?, ?, ?, ?)",
                    citas_seed
                )

        # Sembrar facturas ficticias con líneas de productos para que Dashboard, Facturas y Reportes luzcan reales
        cursor.execute("SELECT COUNT(*) as count FROM facturas")
        if cursor.fetchone()['count'] == 0:
            client_ids = [r['id_cliente'] for r in cursor.execute(
                "SELECT id_cliente FROM clientes WHERE rol = 'cliente' ORDER BY id_cliente ASC"
            ).fetchall()]
            services = cursor.execute(
                "SELECT id_servicio, nombre_servicio, precio FROM servicios WHERE activo = 1 ORDER BY id_servicio ASC"
            ).fetchall()
            products = cursor.execute(
                "SELECT id_producto, nombre_producto, precio_venta FROM productos WHERE activo = 1 ORDER BY id_producto ASC"
            ).fetchall()
            if client_ids and services:
                now_dt = datetime.now()
                facturas_seed = [
                    (0, 1, 'Efectivo', now_dt - timedelta(days=2, hours=3), [0]),
                    (1, 3, 'Tarjeta de Crédito', now_dt - timedelta(days=1, hours=5), [1]),
                    (2, 0, 'Transferencia', now_dt - timedelta(days=1, hours=1), []),
                    (3, 2, 'Tarjeta de Débito', now_dt - timedelta(hours=4), [2]),
                    (4, 3, 'Efectivo', now_dt - timedelta(hours=1), []),
                ]
                for c_idx, s_idx, metodo, fecha_dt, prod_indices in facturas_seed:
                    svc = services[s_idx % len(services)]
                    total = float(svc['precio'])
                    chosen_products = []
                    for p_idx in prod_indices:
                        if products:
                            pr = products[p_idx % len(products)]
                            chosen_products.append(pr)
                            total += float(pr['precio_venta'])
                    cursor.execute(
                        "INSERT INTO facturas (id_cliente, id_servicio, total_pagar, metodo_pago, fecha_emision, estado, precio_servicio, nombre_servicio) "
                        "VALUES (?, ?, ?, ?, ?, 'pagada', ?, ?)",
                        (
                            client_ids[c_idx % len(client_ids)],
                            svc['id_servicio'],
                            round(total, 2),
                            metodo,
                            fecha_dt.strftime('%Y-%m-%d %H:%M:%S'),
                            svc['precio'],
                            svc['nombre_servicio']
                        )
                    )
                    fac_id = cursor.lastrowid
                    for pr in chosen_products:
                        cursor.execute(
                            "INSERT INTO factura_productos (id_factura, id_producto, nombre_producto, cantidad, precio_unitario) VALUES (?, ?, ?, 1, ?)",
                            (fac_id, pr['id_producto'], pr['nombre_producto'], pr['precio_venta'])
                        )

        cursor.execute("SELECT COUNT(*) as count FROM auditoria_roles")
        if cursor.fetchone()['count'] == 0 and admin_id:
            cursor.execute(
                "INSERT INTO auditoria_roles (actor_id, usuario_id, rol_anterior, rol_nuevo) VALUES (?, ?, 'cliente', 'admin')",
                (admin_id, admin_id)
            )

    cursor.execute("COMMIT")
    conn.close()

# Ejecutar inicialización de BD
inicializar_db()

# El bloqueo de intentos persiste entre reinicios y workers del mismo archivo SQLite.
def is_ip_rate_limited(ip):
    now = time.time()
    key = hmac.new(SECRET_KEY.encode('utf-8'), str(ip).encode('utf-8'), hashlib.sha256).hexdigest()
    db = conectar_db()
    row = db.execute(
        "SELECT intentos, bloqueado_hasta, ultimo_intento FROM intentos_login WHERE huella_ip = ?",
        (key,)
    ).fetchone()
    if not row:
        db.close()
        return False, 0
    if now - row['ultimo_intento'] > 900:
        db.execute("DELETE FROM intentos_login WHERE huella_ip = ?", (key,))
        db.commit()
        db.close()
        return False, 0
    locked_until = row['bloqueado_hasta']
    db.close()
    if locked_until > now:
        return True, max(1, int((locked_until - now) // 60) + 1)
    return False, 0

def record_failed_login(ip):
    now = time.time()
    key = hmac.new(SECRET_KEY.encode('utf-8'), str(ip).encode('utf-8'), hashlib.sha256).hexdigest()
    db = conectar_db()
    db.execute("DELETE FROM intentos_login WHERE ultimo_intento <= ?", (now - 900,))
    row = db.execute(
        "SELECT intentos, ultimo_intento FROM intentos_login WHERE huella_ip = ?",
        (key,)
    ).fetchone()
    attempts = row['intentos'] if row and now - row['ultimo_intento'] <= 900 else 0
    attempts += 1
    locked_until = now + 600 if attempts >= 5 else 0
    db.execute(
        "INSERT INTO intentos_login (huella_ip, intentos, bloqueado_hasta, ultimo_intento) "
        "VALUES (?, ?, ?, ?) ON CONFLICT(huella_ip) DO UPDATE SET "
        "intentos = excluded.intentos, bloqueado_hasta = excluded.bloqueado_hasta, "
        "ultimo_intento = excluded.ultimo_intento",
        (key, attempts, locked_until, now)
    )
    db.commit()
    db.close()

def reset_failed_login(ip):
    key = hmac.new(SECRET_KEY.encode('utf-8'), str(ip).encode('utf-8'), hashlib.sha256).hexdigest()
    db = conectar_db()
    db.execute("DELETE FROM intentos_login WHERE huella_ip = ?", (key,))
    db.commit()
    db.close()

def exists_by_id(cursor, table, column, value):
    """Comprueba relaciones usando identificadores SQL definidos por el servidor."""
    try:
        record_id = int(value)
    except (TypeError, ValueError):
        return False
    if record_id <= 0:
        return False
    return cursor.execute(f"SELECT 1 FROM {table} WHERE {column} = ?", (record_id,)).fetchone() is not None

def exists_active_by_id(cursor, table, column, value):
    if table not in ('barberos', 'servicios', 'productos'):
        return exists_by_id(cursor, table, column, value)
    try:
        record_id = int(value)
    except (TypeError, ValueError):
        return False
    return record_id > 0 and cursor.execute(
        f"SELECT 1 FROM {table} WHERE {column} = ? AND activo = 1", (record_id,)
    ).fetchone() is not None

def positive_money(value):
    amount = float(value)
    if not math.isfinite(amount) or amount <= 0:
        raise ValueError('El importe debe ser un número positivo válido.')
    return amount

@app.template_filter('local_datetime')
def format_local_datetime(value):
    if not value:
        return '—'
    try:
        parsed = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone()
        return parsed.strftime('%d/%m/%Y %H:%M')
    except (TypeError, ValueError):
        return str(value)

def pagination_state(total_rows, requested_page, page_size=20):
    try:
        page = max(1, int(requested_page))
    except (TypeError, ValueError):
        page = 1
    pages = max(1, math.ceil(total_rows / page_size))
    page = min(page, pages)
    return page, pages, page_size, (page - 1) * page_size

def service_duration_minutes(value):
    match = re.search(r'\d+', str(value or ''))
    return max(15, min(int(match.group(0)), 480)) if match else 30

def appointment_conflict(cursor, barber_id, service_id, starts_at, exclude_id=None):
    """Detecta cruces de horario usando la duración configurada del servicio."""
    service = cursor.execute(
        "SELECT tiempo_estimado FROM servicios WHERE id_servicio = ?", (service_id,)
    ).fetchone()
    start = datetime.fromisoformat(starts_at)
    end = start + timedelta(minutes=service_duration_minutes(service['tiempo_estimado'] if service else None))
    sql = """
        SELECT citas.id_cita, citas.fecha_hora, servicios.tiempo_estimado
        FROM citas LEFT JOIN servicios ON citas.id_servicio = servicios.id_servicio
        WHERE citas.id_barbero = ? AND citas.estado IN ('programada', 'confirmada')
    """
    params = [int(barber_id)]
    if exclude_id is not None:
        sql += " AND citas.id_cita != ?"
        params.append(int(exclude_id))
    for cita in cursor.execute(sql, params).fetchall():
        try:
            existing_start = datetime.fromisoformat(cita['fecha_hora'])
        except (TypeError, ValueError):
            continue
        existing_end = existing_start + timedelta(minutes=service_duration_minutes(cita['tiempo_estimado']))
        if start < existing_end and end > existing_start:
            return True
    return False

# ==============================================================================
# SEGURIDAD: TOKEN CSRF, CABECERAS HTTP Y CONTROL DE ACCESO
# ==============================================================================
@app.before_request
def create_csp_nonce():
    g.csp_nonce = secrets.token_urlsafe(18)
    g.request_started_at = time.perf_counter()

def get_csrf_token():
    if '_csrf_token' not in session:
        session['_csrf_token'] = secrets.token_hex(32)
    return session['_csrf_token']

@app.context_processor
def inject_security_context():
    demo_enabled = is_demo_mode()
    return dict(
        csrf_token=get_csrf_token,
        csp_nonce=g.csp_nonce,
        current_user_name=session.get('user_name', 'Usuario'),
        current_user_email=session.get('user_email', ''),
        current_user_role=session.get('user_role', 'cliente'),
        is_authenticated=('user_id' in session),
        currency_symbol=APP_CURRENCY_SYMBOL,
        business_name=BUSINESS_NAME,
        business_address=BUSINESS_ADDRESS,
        business_phone=BUSINESS_PHONE,
        demo_mode=demo_enabled,
        demo_admin_email=(DEMO_ADMIN_EMAIL if demo_enabled else ''),
        demo_admin_password=(get_demo_password() if demo_enabled else '')
    )

@app.before_request
def csrf_protect():
    """Valida tokens CSRF en todas las peticiones con métodos no seguros (POST, PUT, DELETE, PATCH)."""
    if request.method in ('POST', 'PUT', 'DELETE', 'PATCH'):
        token = request.form.get('csrf_token') or request.headers.get('X-CSRFToken')
        session_token = session.get('_csrf_token')
        if not session_token or not token or not hmac.compare_digest(str(session_token), str(token)):
            app.logger.warning(f"Intento de ataque CSRF bloqueado desde IP: {request.remote_addr} en {request.path}")
            abort(400, description="Error de seguridad: Token CSRF inválido o ausente. Por favor, recarga el formulario.")

@app.after_request
def set_security_headers(response):
    """Establece cabeceras de seguridad HTTP recomendadas por OWASP."""
    response.headers['X-Content-Type-Options'] = 'nosniff'
    elapsed_ms = (time.perf_counter() - getattr(g, 'request_started_at', time.perf_counter())) * 1000
    response.headers['Server-Timing'] = f"app;dur={elapsed_ms:.1f}"
    if elapsed_ms >= 800:
        app.logger.warning("Solicitud lenta: %s %s %.1f ms", request.method, request.path, elapsed_ms)
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    if session.get('user_id') and request.endpoint != 'static':
        response.headers['Cache-Control'] = 'no-store'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'; "
        "object-src 'none'; "
        "img-src 'self' data: https://images.unsplash.com; "
        "font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
        f"script-src 'self' 'nonce-{g.csp_nonce}' https://cdn.jsdelivr.net; "
        "connect-src 'self'"
    )
    # HSTS solo se envía bajo HTTPS. Tras terminar TLS en un proxy, configúralo
    # para comunicar el esquema de forma fiable antes de activar HSTS.
    if request.is_secure and env_flag('HSTS_ENABLED', IS_PRODUCTION):
        response.headers['Strict-Transport-Security'] = 'max-age=31536000'
    return response

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user_id = session.get('user_id')
        if not user_id:
            flash("Debes iniciar sesión para acceder al panel de administración.", "warning")
            return redirect(url_for('login', next=request.path))
        db = conectar_db()
        user = db.execute("SELECT nombre_completo, correo, rol FROM clientes WHERE id_cliente = ?", (user_id,)).fetchone()
        db.close()
        if not user or user['rol'] != 'admin':
            session.clear()
            abort(403)
        session['user_role'] = user['rol']
        session['user_name'] = user['nombre_completo']
        session['user_email'] = user['correo']
        return f(*args, **kwargs)
    return decorated_function

# ==============================================================================
# MANEJADORES DE ERRORES HTTP PERSONALIZADOS
# ==============================================================================
@app.errorhandler(400)
def bad_request(e):
    return render_template('error.html', code=400, title="Solicitud Incorrecta", message=str(e.description if hasattr(e, 'description') else "La solicitud no pudo ser procesada.")), 400

@app.errorhandler(403)
def forbidden(e):
    return render_template('error.html', code=403, title="Acceso Denegado", message="No tienes permisos para realizar esta acción."), 403

@app.errorhandler(404)
def not_found(e):
    return render_template('error.html', code=404, title="Página No Encontrada", message="El recurso que buscas no existe o ha sido movido."), 404

@app.errorhandler(500)
def internal_error(e):
    return render_template('error.html', code=500, title="Error Interno del Servidor", message="Ocurrió un error inesperado. Por favor intenta nuevamente más tarde."), 500

# ==============================================================================
# RUTAS DE AUTENTICACIÓN
# ==============================================================================
@app.route('/', methods=['GET', 'POST'])
@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    error = None
    ip = request.remote_addr or '127.0.0.1'

    # Verificar si la IP está bloqueada por exceso de intentos fallidos
    is_blocked, remaining_minutes = is_ip_rate_limited(ip)
    if is_blocked:
        error = f"Demasiados intentos fallidos. Tu IP ha sido bloqueada temporalmente. Intenta nuevamente en {remaining_minutes} minutos."
        return render_template('login.html', error=error)

    if request.method == 'POST':
        correo = request.form.get('correo', '').strip().lower()
        contraseña = request.form.get('contraseña', '')

        if not correo or not contraseña:
            error = "Por favor ingresa tanto el correo como la contraseña."
        else:
            db = conectar_db()
            cursor = db.cursor()
            cursor.execute("SELECT * FROM clientes WHERE correo = ?", (correo,))
            user = cursor.fetchone()
            db.close()

            if user and check_password_hash(user['contraseña'], contraseña):
                reset_failed_login(ip)
                if user['rol'] != 'admin':
                    error = "Acceso denegado. Credenciales incorrectas."
                    return render_template('login.html', error=error)
                # Login exitoso: Resetear contador de fallos y regenerar sesión
                session.clear()
                session.permanent = True
                session['user_id'] = user['id_cliente']
                session['user_name'] = user['nombre_completo']
                session['user_email'] = user['correo']
                session['user_role'] = user['rol']
                session['_csrf_token'] = secrets.token_hex(32)

                flash(f"¡Bienvenido de vuelta, {user['nombre_completo']}!", "success")
                next_url = request.args.get('next')
                parsed_next = urlsplit(next_url or '')
                if next_url and next_url.startswith('/') and not next_url.startswith('//') and '\\' not in next_url and not parsed_next.scheme and not parsed_next.netloc:
                    return redirect(next_url)
                return redirect(url_for('dashboard'))
            else:
                record_failed_login(ip)
                error = "Acceso denegado. Credenciales incorrectas."

    return render_template('login.html', error=error)

@app.route('/demo-login', methods=['POST'])
def demo_login():
    """Acceso en 1 clic protegido por CSRF, habilitado únicamente cuando BARBERSOFT_DEMO_MODE=true."""
    if not is_demo_mode():
        abort(404)

    db = conectar_db()
    user = db.execute("SELECT * FROM clientes WHERE correo = ?", (DEMO_ADMIN_EMAIL,)).fetchone()
    if not user:
        db.execute(
            "INSERT INTO clientes (nombre_completo, telefono, correo, contraseña, rol) VALUES (?, ?, ?, ?, 'admin')",
            ('Administrador Demo', '+504 2200-0000', DEMO_ADMIN_EMAIL, generate_password_hash(get_demo_password()))
        )
        db.commit()
        user = db.execute("SELECT * FROM clientes WHERE correo = ?", (DEMO_ADMIN_EMAIL,)).fetchone()
    elif user['rol'] != 'admin':
        db.execute("UPDATE clientes SET rol = 'admin' WHERE id_cliente = ?", (user['id_cliente'],))
        db.commit()
        user = db.execute("SELECT * FROM clientes WHERE correo = ?", (DEMO_ADMIN_EMAIL,)).fetchone()
    db.close()

    session.clear()
    session.permanent = True
    session['user_id'] = user['id_cliente']
    session['user_name'] = user['nombre_completo']
    session['user_email'] = user['correo']
    session['user_role'] = user['rol']
    session['_csrf_token'] = secrets.token_hex(32)

    flash("Has ingresado en Modo Demo Público. Explora libremente todos los módulos con datos ficticios.", "success")
    return redirect(url_for('dashboard'))

@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    flash("Has cerrado sesión correctamente. ¡Hasta pronto!", "info")
    return redirect(url_for('login'))

# ==============================================================================
# DASHBOARD PRINCIPAL
# ==============================================================================
@app.route('/dashboard')
@admin_required
def dashboard():
    db = conectar_db()
    cursor = db.cursor()
    
    # Métricas dinámicas reales
    cursor.execute("SELECT COUNT(*) as total FROM clientes")
    total_clientes = cursor.fetchone()['total']
    
    cursor.execute("SELECT COUNT(*) as total FROM barberos WHERE activo = 1")
    total_barberos = cursor.fetchone()['total']

    cursor.execute("SELECT COUNT(*) as total FROM servicios WHERE activo = 1")
    total_servicios = cursor.fetchone()['total']

    cursor.execute("SELECT COUNT(*) as total FROM productos WHERE activo = 1")
    total_productos = cursor.fetchone()['total']

    cursor.execute("SELECT COUNT(*) as total FROM citas WHERE estado IN ('programada', 'confirmada')")
    total_citas = cursor.fetchone()['total']

    # Citas para hoy
    fecha_hoy = datetime.now().strftime('%Y-%m-%d')
    cursor.execute("SELECT COUNT(*) as total FROM citas WHERE fecha_hora LIKE ? AND estado IN ('programada', 'confirmada')", (f"{fecha_hoy}%",))
    citas_hoy = cursor.fetchone()['total']

    # Ingresos totales
    cursor.execute("SELECT SUM(total_pagar) as total FROM facturas WHERE estado = 'pagada'")
    fila_ventas = cursor.fetchone()
    total_ingresos = fila_ventas['total'] if fila_ventas and fila_ventas['total'] else 0.0

    # Próximas citas recientes
    cursor.execute("""
        SELECT citas.*, clientes.nombre_completo as cliente_nombre, 
               barberos.nombre_barbero, servicios.nombre_servicio
        FROM citas
        JOIN clientes ON citas.id_cliente = clientes.id_cliente
        JOIN barberos ON citas.id_barbero = barberos.id_barbero
        JOIN servicios ON citas.id_servicio = servicios.id_servicio
        WHERE citas.estado IN ('programada', 'confirmada')
        ORDER BY citas.fecha_hora ASC
        LIMIT 5
    """)
    proximas_citas = cursor.fetchall()

    # Facturas recientes
    cursor.execute("""
        SELECT facturas.*, clientes.nombre_completo as cliente_nombre
        FROM facturas
        JOIN clientes ON facturas.id_cliente = clientes.id_cliente
        WHERE facturas.estado = 'pagada'
        ORDER BY facturas.id_factura DESC
        LIMIT 5
    """)
    facturas_recientes = cursor.fetchall()

    db.close()
    
    return render_template(
        'dashboard.html',
        total_clientes=total_clientes,
        total_barberos=total_barberos,
        total_servicios=total_servicios,
        total_productos=total_productos,
        total_citas=total_citas,
        citas_hoy=citas_hoy,
        total_ingresos=total_ingresos,
        proximas_citas=proximas_citas,
        facturas_recientes=facturas_recientes
    )

# ==============================================================================
# GESTIÓN DE CLIENTES (CRUD COMPLETO)
# ==============================================================================
@app.route('/clientes')
@admin_required
def clientes():
    db = conectar_db()
    q = request.args.get('q', '').strip()[:100]
    where = "WHERE nombre_completo LIKE ? OR correo LIKE ? OR telefono LIKE ?" if q else ""
    params = [f"%{q}%"] * 3 if q else []
    total = db.execute(f"SELECT COUNT(*) FROM clientes {where}", params).fetchone()[0]
    page, total_pages, page_size, offset = pagination_state(total, request.args.get('page'))
    cursor = db.cursor()
    cursor.execute(
        f"SELECT id_cliente, nombre_completo, telefono, correo FROM clientes {where} ORDER BY id_cliente DESC LIMIT ? OFFSET ?",
        (*params, page_size, offset)
    )
    clientes_list = cursor.fetchall()
    db.close()
    return render_template('clientes.html', clientes=clientes_list, search_query=q, current_page=page, total_pages=total_pages, total_rows=total)

@app.route('/nuevo_cliente', methods=['GET', 'POST'])
@admin_required
def nuevo_cliente():
    error = None
    if request.method == 'POST':
        nombre_completo = request.form.get('nombre_completo', '').strip()
        telefono = request.form.get('telefono', '').strip()
        correo = request.form.get('correo', '').strip().lower()
        contraseña = request.form.get('contraseña', '')

        # Validaciones de entrada
        if not nombre_completo or not correo or not contraseña:
            error = "Todos los campos obligatorios deben ser completados."
        elif not re.match(r"[^@]+@[^@]+\.[^@]+", correo):
            error = "Por favor ingresa un correo electrónico válido."
        elif len(contraseña) < 12:
            error = "La contraseña debe tener al menos 12 caracteres."
        else:
            db = conectar_db()
            cursor = db.cursor()
            cursor.execute("SELECT id_cliente FROM clientes WHERE correo = ?", (correo,))
            if cursor.fetchone():
                error = "El correo electrónico ya está registrado. Por favor utiliza otro."
                db.close()
            else:
                hashed_pw = generate_password_hash(contraseña)
                cursor.execute(
                    "INSERT INTO clientes (nombre_completo, telefono, correo, contraseña) VALUES (?, ?, ?, ?)",
                    (nombre_completo, telefono, correo, hashed_pw)
                )
                db.commit()
                db.close()
                flash("Cliente registrado con éxito en el sistema.", "success")
                return redirect(url_for('clientes'))

    return render_template('nuevo_cliente.html', error=error)

@app.route('/editar_cliente/<int:id_cliente>', methods=['POST'])
@admin_required
def editar_cliente(id_cliente):
    nombre_completo = request.form.get('nombre_completo', '').strip()
    telefono = request.form.get('telefono', '').strip()
    correo = request.form.get('correo', '').strip().lower()
    nueva_contraseña = request.form.get('contraseña', '').strip()

    if not nombre_completo or not correo:
        flash("El nombre y el correo son obligatorios.", "danger")
        return redirect(url_for('clientes'))

    if not re.match(r"[^@]+@[^@]+\.[^@]+", correo):
        flash("Correo electrónico no válido.", "danger")
        return redirect(url_for('clientes'))

    db = conectar_db()
    cursor = db.cursor()

    if is_demo_mode():
        target_account = cursor.execute("SELECT correo FROM clientes WHERE id_cliente = ?", (id_cliente,)).fetchone()
        if target_account and target_account['correo'] == DEMO_ADMIN_EMAIL:
            db.close()
            flash("En Modo Demo la cuenta principal de acceso público está protegida; puedes crear o editar otros clientes.", "warning")
            return redirect(url_for('clientes'))
    
    # Verificar que el correo no esté ocupado por otro cliente
    cursor.execute("SELECT id_cliente FROM clientes WHERE correo = ? AND id_cliente != ?", (correo, id_cliente))
    if cursor.fetchone():
        db.close()
        flash("Ese correo ya está registrado por otro cliente.", "danger")
        return redirect(url_for('clientes'))

    if nueva_contraseña:
        if len(nueva_contraseña) < 12:
            db.close()
            flash("La nueva contraseña debe tener al menos 12 caracteres.", "danger")
            return redirect(url_for('clientes'))
        hashed_pw = generate_password_hash(nueva_contraseña)
        cursor.execute(
            "UPDATE clientes SET nombre_completo = ?, telefono = ?, correo = ?, contraseña = ? WHERE id_cliente = ?",
            (nombre_completo, telefono, correo, hashed_pw, id_cliente)
        )
    else:
        cursor.execute(
            "UPDATE clientes SET nombre_completo = ?, telefono = ?, correo = ? WHERE id_cliente = ?",
            (nombre_completo, telefono, correo, id_cliente)
        )
    db.commit()
    db.close()
    flash("Datos del cliente actualizados correctamente.", "success")
    return redirect(url_for('clientes'))

@app.route('/eliminar_cliente/<int:id_cliente>', methods=['POST'])
@admin_required
def eliminar_cliente(id_cliente):
    # Evitar que el usuario logueado se autoelimine
    if id_cliente == session.get('user_id'):
        flash("No puedes eliminar la cuenta con la que has iniciado sesión.", "danger")
        return redirect(url_for('clientes'))

    db = conectar_db()
    cursor = db.cursor()
    cursor.execute("SELECT rol, correo FROM clientes WHERE id_cliente = ?", (id_cliente,))
    cuenta = cursor.fetchone()
    if is_demo_mode() and cuenta and cuenta['correo'] == DEMO_ADMIN_EMAIL:
        db.close()
        flash("En Modo Demo no se puede eliminar la cuenta principal de acceso público.", "warning")
        return redirect(url_for('clientes'))
    if cuenta and cuenta['rol'] == 'admin':
        db.close()
        flash("Primero cambia esta cuenta a cliente desde Administración de usuarios.", "danger")
        return redirect(url_for('clientes'))
    historial = db.execute(
        "SELECT (SELECT COUNT(*) FROM citas WHERE id_cliente = ?) + "
        "(SELECT COUNT(*) FROM facturas WHERE id_cliente = ?)",
        (id_cliente, id_cliente)
    ).fetchone()[0]
    if historial:
        db.close()
        flash("Esta cuenta tiene historial de citas o cobros. No se puede eliminar para conservar los registros.", "warning")
        return redirect(url_for('clientes'))
    cursor.execute("DELETE FROM clientes WHERE id_cliente = ?", (id_cliente,))
    db.commit()
    db.close()
    flash("Cliente eliminado del sistema.", "info")
    return redirect(url_for('clientes'))

@app.route('/usuarios')
@admin_required
def usuarios():
    db = conectar_db()
    usuarios_list = db.execute(
        "SELECT id_cliente, nombre_completo, correo, telefono, rol FROM clientes ORDER BY nombre_completo COLLATE NOCASE"
    ).fetchall()
    total_admins = db.execute("SELECT COUNT(*) FROM clientes WHERE rol = 'admin'").fetchone()[0]
    cambios_rol = db.execute("""
        SELECT auditoria_roles.*, actor.nombre_completo AS actor_nombre,
               usuario.nombre_completo AS usuario_nombre
        FROM auditoria_roles
        LEFT JOIN clientes AS actor ON auditoria_roles.actor_id = actor.id_cliente
        LEFT JOIN clientes AS usuario ON auditoria_roles.usuario_id = usuario.id_cliente
        ORDER BY auditoria_roles.id_cambio DESC
        LIMIT 8
    """).fetchall()
    db.close()
    return render_template(
        'usuarios.html', usuarios=usuarios_list,
        current_user_id=session.get('user_id'), total_admins=total_admins,
        cambios_rol=cambios_rol
    )

@app.route('/admin/backup')
@admin_required
def descargar_respaldo():
    descriptor, backup_path = tempfile.mkstemp(prefix='barbersoft-respaldo-', suffix='.db')
    os.close(descriptor)
    try:
        source = sqlite3.connect(DB_PATH, timeout=30)
        target = sqlite3.connect(backup_path)
        try:
            source.backup(target)
            integrity = target.execute("PRAGMA integrity_check").fetchone()[0]
            if integrity != 'ok':
                raise RuntimeError('El respaldo no pasó la verificación de integridad.')
        finally:
            target.close()
            source.close()
        response = send_file(
            backup_path, as_attachment=True,
            download_name=f"barbersoft-respaldo-{datetime.now().strftime('%Y%m%d-%H%M%S')}.db",
            mimetype='application/vnd.sqlite3', max_age=0
        )
        response.call_on_close(lambda: os.path.exists(backup_path) and os.remove(backup_path))
        response.headers['Cache-Control'] = 'no-store'
        return response
    except Exception:
        if os.path.exists(backup_path):
            os.remove(backup_path)
        app.logger.exception('No se pudo crear el respaldo solicitado por el administrador.')
        abort(500, description="No se pudo generar el respaldo de la base de datos.")

@app.route('/admin/exportar/<tipo>.csv')
@admin_required
def exportar_csv(tipo):
    consultas = {
        'clientes': (["Nombre", "Teléfono", "Correo"], "SELECT nombre_completo, telefono, correo FROM clientes WHERE rol != 'admin' ORDER BY nombre_completo COLLATE NOCASE"),
        'barberos': (["Barbero", "Especialidad", "Estado"], "SELECT nombre_barbero, especialidad, CASE activo WHEN 1 THEN 'Activo' ELSE 'Archivado' END FROM barberos ORDER BY nombre_barbero COLLATE NOCASE"),
        'servicios': (["Servicio", "Precio", "Duración", "Estado"], "SELECT nombre_servicio, precio, tiempo_estimado, CASE activo WHEN 1 THEN 'Activo' ELSE 'Archivado' END FROM servicios ORDER BY nombre_servicio COLLATE NOCASE"),
        'productos': (["Producto", "Categoría", "Precio", "Stock", "Descripción", "Estado"], "SELECT nombre_producto, categoria, precio_venta, stock, descripcion, CASE activo WHEN 1 THEN 'Activo' ELSE 'Archivado' END FROM productos ORDER BY nombre_producto COLLATE NOCASE"),
        'citas': (["Fecha", "Cliente", "Barbero", "Servicio", "Estado"], "SELECT citas.fecha_hora, clientes.nombre_completo, barberos.nombre_barbero, servicios.nombre_servicio, citas.estado FROM citas LEFT JOIN clientes ON citas.id_cliente=clientes.id_cliente LEFT JOIN barberos ON citas.id_barbero=barberos.id_barbero LEFT JOIN servicios ON citas.id_servicio=servicios.id_servicio ORDER BY citas.fecha_hora"),
        'facturas': (["Número", "Fecha", "Cliente", "Detalle", "Total", "Método", "Estado"], "SELECT facturas.id_factura, facturas.fecha_emision, clientes.nombre_completo, COALESCE(facturas.nombre_servicio, servicios.nombre_servicio, 'Venta de productos'), facturas.total_pagar, facturas.metodo_pago, facturas.estado FROM facturas LEFT JOIN clientes ON facturas.id_cliente=clientes.id_cliente LEFT JOIN servicios ON facturas.id_servicio=servicios.id_servicio ORDER BY facturas.id_factura DESC")
    }
    if tipo not in consultas:
        abort(404)
    headers, sql = consultas[tipo]
    db = conectar_db()
    rows = db.execute(sql).fetchall()
    db.close()
    output = io.StringIO(newline='')
    writer = csv.writer(output)
    writer.writerow(headers)
    for row in rows:
        safe_row = []
        for value in row:
            cell = '' if value is None else str(value)
            if cell.lstrip().startswith(('=', '+', '-', '@')):
                cell = "'" + cell
            safe_row.append(cell)
        writer.writerow(safe_row)
    filename = f"barbersoft_{tipo}_{datetime.now().strftime('%Y%m%d')}.csv"
    response = Response('\ufeff' + output.getvalue(), mimetype='text/csv; charset=utf-8')
    response.headers['Content-Disposition'] = f'attachment; filename="{filename}"'
    response.headers['Cache-Control'] = 'no-store'
    return response

@app.route('/usuarios/<int:id_cliente>/rol', methods=['POST'])
@admin_required
def cambiar_rol_usuario(id_cliente):
    nuevo_rol = request.form.get('rol', '').strip().lower()
    if nuevo_rol not in ('admin', 'cliente'):
        abort(400, description="Rol de usuario no válido.")
    if id_cliente == session.get('user_id'):
        flash("No puedes cambiar tu propio rol desde esta sesión.", "warning")
        return redirect(url_for('usuarios'))

    db = conectar_db()
    db.execute("BEGIN IMMEDIATE")
    usuario = db.execute("SELECT rol, correo FROM clientes WHERE id_cliente = ?", (id_cliente,)).fetchone()
    if not usuario:
        db.close()
        abort(404)
    if is_demo_mode() and usuario['correo'] == DEMO_ADMIN_EMAIL:
        db.rollback()
        db.close()
        flash("En Modo Demo la cuenta administradora principal no puede cambiar de rol.", "warning")
        return redirect(url_for('usuarios'))
    if usuario['rol'] == 'admin' and nuevo_rol != 'admin':
        total_admins = db.execute("SELECT COUNT(*) FROM clientes WHERE rol = 'admin'").fetchone()[0]
        if total_admins <= 1:
            db.close()
            flash("Debe quedar al menos una cuenta administradora activa.", "danger")
            return redirect(url_for('usuarios'))

    if usuario['rol'] != nuevo_rol:
        db.execute("UPDATE clientes SET rol = ? WHERE id_cliente = ?", (nuevo_rol, id_cliente))
        db.execute(
            "INSERT INTO auditoria_roles (actor_id, usuario_id, rol_anterior, rol_nuevo) VALUES (?, ?, ?, ?)",
            (session.get('user_id'), id_cliente, usuario['rol'], nuevo_rol)
        )
    db.commit()
    db.close()
    flash("Permisos actualizados correctamente.", "success")
    return redirect(url_for('usuarios'))

# ==============================================================================
# GESTIÓN DE BARBEROS (CRUD COMPLETO)
# ==============================================================================
@app.route('/barberos')
@admin_required
def barberos():
    db = conectar_db()
    cursor = db.cursor()
    show_archived = request.args.get('archivados') == '1'
    q = request.args.get('q', '').strip()[:100]
    active = 0 if show_archived else 1
    where = "AND (nombre_barbero LIKE ? OR especialidad LIKE ?)" if q else ""
    params = [active, f"%{q}%", f"%{q}%"] if q else [active]
    total = db.execute(f"SELECT COUNT(*) FROM barberos WHERE activo = ? {where}", params).fetchone()[0]
    page, total_pages, page_size, offset = pagination_state(total, request.args.get('page'))
    cursor.execute(
        f"SELECT * FROM barberos WHERE activo = ? {where} ORDER BY id_barbero DESC LIMIT ? OFFSET ?",
        (*params, page_size, offset)
    )
    barberos_list = cursor.fetchall()
    db.close()
    return render_template('barberos.html', barberos=barberos_list, show_archived=show_archived, search_query=q, current_page=page, total_pages=total_pages, total_rows=total)

@app.route('/nuevo_barbero', methods=['GET', 'POST'])
@admin_required
def nuevo_barbero():
    error = None
    if request.method == 'POST':
        nombre_barbero = request.form.get('nombre_barbero', '').strip()
        especialidad = request.form.get('especialidad', '').strip()

        if not nombre_barbero:
            error = "El nombre del barbero es obligatorio."
        else:
            db = conectar_db()
            cursor = db.cursor()
            cursor.execute(
                "INSERT INTO barberos (nombre_barbero, especialidad) VALUES (?, ?)",
                (nombre_barbero, especialidad or 'Corte & Estilo General')
            )
            db.commit()
            db.close()
            flash("Barbero agregado al equipo con éxito.", "success")
            return redirect(url_for('barberos'))

    return render_template('nuevo_barbero.html', error=error)

@app.route('/editar_barbero/<int:id_barbero>', methods=['POST'])
@admin_required
def editar_barbero(id_barbero):
    nombre_barbero = request.form.get('nombre_barbero', '').strip()
    especialidad = request.form.get('especialidad', '').strip()

    if not nombre_barbero:
        flash("El nombre del barbero es obligatorio.", "danger")
        return redirect(url_for('barberos'))

    db = conectar_db()
    cursor = db.cursor()
    cursor.execute(
        "UPDATE barberos SET nombre_barbero = ?, especialidad = ? WHERE id_barbero = ?",
        (nombre_barbero, especialidad or 'Corte General', id_barbero)
    )
    db.commit()
    db.close()
    flash("Información del barbero actualizada.", "success")
    return redirect(url_for('barberos'))

@app.route('/eliminar_barbero/<int:id_barbero>', methods=['POST'])
@admin_required
def eliminar_barbero(id_barbero):
    db = conectar_db()
    cursor = db.cursor()
    cursor.execute("UPDATE barberos SET activo = 0 WHERE id_barbero = ?", (id_barbero,))
    db.commit()
    db.close()
    flash("Barbero archivado; su historial de citas se conserva.", "info")
    return redirect(url_for('barberos'))

@app.route('/barberos/<int:id_barbero>/restaurar', methods=['POST'])
@admin_required
def restaurar_barbero(id_barbero):
    db = conectar_db()
    db.execute("UPDATE barberos SET activo = 1 WHERE id_barbero = ?", (id_barbero,))
    db.commit()
    db.close()
    flash("Barbero restaurado al equipo activo.", "success")
    return redirect(url_for('barberos', archivados=1))

# ==============================================================================
# GESTIÓN DE SERVICIOS (CRUD COMPLETO)
# ==============================================================================
@app.route('/servicios')
@admin_required
def servicios():
    db = conectar_db()
    cursor = db.cursor()
    show_archived = request.args.get('archivados') == '1'
    q = request.args.get('q', '').strip()[:100]
    active = 0 if show_archived else 1
    where = "AND nombre_servicio LIKE ?" if q else ""
    params = [active, f"%{q}%"] if q else [active]
    total = db.execute(f"SELECT COUNT(*) FROM servicios WHERE activo = ? {where}", params).fetchone()[0]
    page, total_pages, page_size, offset = pagination_state(total, request.args.get('page'))
    cursor.execute(
        f"SELECT * FROM servicios WHERE activo = ? {where} ORDER BY id_servicio DESC LIMIT ? OFFSET ?",
        (*params, page_size, offset)
    )
    servicios_list = cursor.fetchall()
    db.close()
    return render_template('servicios.html', servicios=servicios_list, show_archived=show_archived, search_query=q, current_page=page, total_pages=total_pages, total_rows=total)

@app.route('/nuevo_servicio', methods=['GET', 'POST'])
@admin_required
def nuevo_servicio():
    error = None
    if request.method == 'POST':
        nombre_servicio = request.form.get('nombre_servicio', '').strip()
        precio_raw = request.form.get('precio', '').strip()
        tiempo_estimado = request.form.get('tiempo_estimado', '').strip()

        try:
            precio = positive_money(precio_raw)
        except (ValueError, TypeError):
            error = "El precio debe ser un número positivo válido."

        if not error:
            if not nombre_servicio:
                error = "El nombre del servicio es obligatorio."
            else:
                db = conectar_db()
                cursor = db.cursor()
                cursor.execute(
                    "INSERT INTO servicios (nombre_servicio, precio, tiempo_estimado) VALUES (?, ?, ?)",
                    (nombre_servicio, precio, f"{tiempo_estimado} min" if tiempo_estimado.isdigit() else tiempo_estimado)
                )
                db.commit()
                db.close()
                flash("Servicio agregado exitosamente al catálogo.", "success")
                return redirect(url_for('servicios'))

    return render_template('nuevo_servicio.html', error=error)

@app.route('/editar_servicio/<int:id_servicio>', methods=['POST'])
@admin_required
def editar_servicio(id_servicio):
    nombre_servicio = request.form.get('nombre_servicio', '').strip()
    precio_raw = request.form.get('precio', '').strip()
    tiempo_estimado = request.form.get('tiempo_estimado', '').strip()

    try:
        precio = positive_money(precio_raw)
    except (ValueError, TypeError):
        flash("El precio debe ser un número positivo.", "danger")
        return redirect(url_for('servicios'))

    if not nombre_servicio:
        flash("El nombre del servicio es obligatorio.", "danger")
        return redirect(url_for('servicios'))

    db = conectar_db()
    cursor = db.cursor()
    cursor.execute(
        "UPDATE servicios SET nombre_servicio = ?, precio = ?, tiempo_estimado = ? WHERE id_servicio = ?",
        (nombre_servicio, precio, f"{tiempo_estimado} min" if tiempo_estimado.isdigit() else tiempo_estimado, id_servicio)
    )
    db.commit()
    db.close()
    flash("Servicio actualizado correctamente.", "success")
    return redirect(url_for('servicios'))

@app.route('/eliminar_servicio/<int:id_servicio>', methods=['POST'])
@admin_required
def eliminar_servicio(id_servicio):
    db = conectar_db()
    cursor = db.cursor()
    cursor.execute("UPDATE servicios SET activo = 0 WHERE id_servicio = ?", (id_servicio,))
    db.commit()
    db.close()
    flash("Servicio archivado; los comprobantes existentes conservan su historial.", "info")
    return redirect(url_for('servicios'))

@app.route('/servicios/<int:id_servicio>/restaurar', methods=['POST'])
@admin_required
def restaurar_servicio(id_servicio):
    db = conectar_db()
    db.execute("UPDATE servicios SET activo = 1 WHERE id_servicio = ?", (id_servicio,))
    db.commit()
    db.close()
    flash("Servicio restaurado al catálogo activo.", "success")
    return redirect(url_for('servicios', archivados=1))

# ==============================================================================
# GESTIÓN DE PRODUCTOS / INVENTARIO (CRUD COMPLETO)
# ==============================================================================
@app.route('/productos')
@admin_required
def productos():
    db = conectar_db()
    cursor = db.cursor()
    show_archived = request.args.get('archivados') == '1'
    q = request.args.get('q', '').strip()[:100]
    active = 0 if show_archived else 1
    where = "AND (nombre_producto LIKE ? OR categoria LIKE ?)" if q else ""
    params = [active, f"%{q}%", f"%{q}%"] if q else [active]
    total = db.execute(f"SELECT COUNT(*) FROM productos WHERE activo = ? {where}", params).fetchone()[0]
    page, total_pages, page_size, offset = pagination_state(total, request.args.get('page'))
    cursor.execute(
        f"SELECT * FROM productos WHERE activo = ? {where} ORDER BY id_producto DESC LIMIT ? OFFSET ?",
        (*params, page_size, offset)
    )
    productos_list = cursor.fetchall()
    db.close()
    return render_template('productos.html', productos=productos_list, show_archived=show_archived, search_query=q, current_page=page, total_pages=total_pages, total_rows=total)

@app.route('/nuevo_producto', methods=['GET', 'POST'])
@admin_required
def nuevo_producto():
    error = None
    if request.method == 'POST':
        nombre_producto = request.form.get('nombre_producto', '').strip()
        precio_raw = request.form.get('precio_venta', '').strip()
        stock_raw = request.form.get('stock', '').strip()
        categoria = request.form.get('categoria', 'General').strip()
        descripcion = request.form.get('descripcion', '').strip()

        try:
            precio_venta = float(precio_raw)
            stock = int(stock_raw)
            if not math.isfinite(precio_venta) or precio_venta < 0 or stock < 0:
                raise ValueError()
        except (ValueError, TypeError):
            error = "El precio y el stock deben ser valores numéricos positivos."

        if not error:
            if not nombre_producto:
                error = "El nombre del producto es obligatorio."
            else:
                db = conectar_db()
                cursor = db.cursor()
                cursor.execute(
                    "INSERT INTO productos (nombre_producto, precio_venta, stock, categoria, descripcion) VALUES (?, ?, ?, ?, ?)",
                    (nombre_producto, precio_venta, stock, categoria, descripcion)
                )
                db.commit()
                db.close()
                flash("Producto agregado al inventario.", "success")
                return redirect(url_for('productos'))

    return render_template('nuevo_producto.html', error=error)

@app.route('/editar_producto/<int:id_producto>', methods=['POST'])
@admin_required
def editar_producto(id_producto):
    nombre_producto = request.form.get('nombre_producto', '').strip()
    precio_raw = request.form.get('precio_venta', '').strip()
    stock_raw = request.form.get('stock', '').strip()
    categoria = request.form.get('categoria', 'General').strip()
    descripcion = request.form.get('descripcion', '').strip()

    try:
        precio_venta = float(precio_raw)
        stock = int(stock_raw)
        if not math.isfinite(precio_venta) or precio_venta < 0 or stock < 0:
            raise ValueError()
    except (ValueError, TypeError):
        flash("El precio y el stock deben ser valores válidos.", "danger")
        return redirect(url_for('productos'))

    if not nombre_producto:
        flash("El nombre del producto es obligatorio.", "danger")
        return redirect(url_for('productos'))

    db = conectar_db()
    cursor = db.cursor()
    cursor.execute(
        "UPDATE productos SET nombre_producto = ?, precio_venta = ?, stock = ?, categoria = ?, descripcion = ? WHERE id_producto = ?",
        (nombre_producto, precio_venta, stock, categoria, descripcion, id_producto)
    )
    db.commit()
    db.close()
    flash("Producto actualizado en el inventario.", "success")
    return redirect(url_for('productos'))

@app.route('/eliminar_producto/<int:id_producto>', methods=['POST'])
@admin_required
def eliminar_producto(id_producto):
    db = conectar_db()
    cursor = db.cursor()
    cursor.execute("UPDATE productos SET activo = 0 WHERE id_producto = ?", (id_producto,))
    db.commit()
    db.close()
    flash("Producto archivado; el historial de ventas se conserva.", "info")
    return redirect(url_for('productos'))

@app.route('/productos/<int:id_producto>/restaurar', methods=['POST'])
@admin_required
def restaurar_producto(id_producto):
    db = conectar_db()
    db.execute("UPDATE productos SET activo = 1 WHERE id_producto = ?", (id_producto,))
    db.commit()
    db.close()
    flash("Producto restaurado al inventario activo.", "success")
    return redirect(url_for('productos', archivados=1))

# ==============================================================================
# GESTIÓN DE CITAS (CRUD COMPLETO)
# ==============================================================================
@app.route('/citas')
@admin_required
def citas():
    db = conectar_db()
    cursor = db.cursor()
    q = request.args.get('q', '').strip()[:100]
    where = "WHERE clientes.nombre_completo LIKE ? OR barberos.nombre_barbero LIKE ? OR servicios.nombre_servicio LIKE ?" if q else ""
    params = [f"%{q}%"] * 3 if q else []
    joins = """
        SELECT citas.*, clientes.nombre_completo, barberos.nombre_barbero, servicios.nombre_servicio, servicios.precio
        FROM citas 
        JOIN clientes ON citas.id_cliente = clientes.id_cliente 
        JOIN barberos ON citas.id_barbero = barberos.id_barbero 
        JOIN servicios ON citas.id_servicio = servicios.id_servicio
    """
    total = db.execute(f"SELECT COUNT(*) FROM citas JOIN clientes ON citas.id_cliente=clientes.id_cliente JOIN barberos ON citas.id_barbero=barberos.id_barbero JOIN servicios ON citas.id_servicio=servicios.id_servicio {where}", params).fetchone()[0]
    page, total_pages, page_size, offset = pagination_state(total, request.args.get('page'))
    cursor.execute(f"{joins} {where} ORDER BY citas.fecha_hora ASC LIMIT ? OFFSET ?", (*params, page_size, offset))
    citas_list = cursor.fetchall()

    cursor.execute("SELECT id_cliente, nombre_completo FROM clientes")
    clientes_list = cursor.fetchall()
    cursor.execute("SELECT id_barbero, nombre_barbero FROM barberos WHERE activo = 1")
    barberos_list = cursor.fetchall()
    cursor.execute("SELECT id_servicio, nombre_servicio, precio FROM servicios WHERE activo = 1")
    servicios_list = cursor.fetchall()

    db.close()
    return render_template(
        'citas.html', 
        citas=citas_list,
        clientes=clientes_list,
        barberos=barberos_list,
        servicios=servicios_list,
        search_query=q, current_page=page, total_pages=total_pages, total_rows=total
    )

@app.route('/nueva_cita', methods=['GET', 'POST'])
@admin_required
def nueva_cita():
    db = conectar_db()
    cursor = db.cursor()
    error = None

    if request.method == 'POST':
        id_cliente = request.form.get('id_cliente')
        id_barbero = request.form.get('id_barbero')
        id_servicio = request.form.get('id_servicio')
        fecha_hora = request.form.get('fecha_hora')
        try:
            repeat_weeks = int(request.form.get('repeat_weeks', '0'))
            if repeat_weeks not in (0, 3, 7, 11):
                raise ValueError()
        except (TypeError, ValueError):
            repeat_weeks = 0
            error = "Selecciona una repetición semanal válida."

        if not error and (not id_cliente or not id_barbero or not id_servicio or not fecha_hora):
            error = "Todos los campos para agendar la cita son obligatorios."
        elif not error:
            try:
                datetime.fromisoformat(fecha_hora)
            except ValueError:
                error = "La fecha y hora no tienen un formato válido."
            if not error and not exists_by_id(cursor, 'clientes', 'id_cliente', id_cliente):
                error = "Selecciona un cliente válido."
            if not error and not exists_active_by_id(cursor, 'barberos', 'id_barbero', id_barbero):
                error = "Selecciona un barbero válido."
            if not error and not exists_active_by_id(cursor, 'servicios', 'id_servicio', id_servicio):
                error = "Selecciona un servicio válido."
            if not error:
                fecha_inicio = datetime.fromisoformat(fecha_hora)
                db.execute("BEGIN IMMEDIATE")
            if not error:
                for week_offset in range(repeat_weeks + 1):
                    candidate = (fecha_inicio + timedelta(weeks=week_offset)).isoformat(timespec='minutes')
                    if appointment_conflict(cursor, id_barbero, id_servicio, candidate):
                        db.rollback()
                        error = f"El horario de la semana {week_offset + 1} se cruza con otro turno; no se guardó ninguna cita."
                        break
                    cursor.execute(
                        "INSERT INTO citas (id_cliente, id_barbero, id_servicio, fecha_hora, estado) VALUES (?, ?, ?, ?, 'programada')",
                        (int(id_cliente), int(id_barbero), int(id_servicio), candidate)
                    )
            if not error:
                db.commit()
                db.close()
                flash(f"{repeat_weeks + 1} cita(s) semanal(es) agendada(s) correctamente.", "success")
                return redirect(url_for('citas'))
    
    cursor.execute("SELECT id_cliente, nombre_completo FROM clientes ORDER BY nombre_completo ASC")
    clientes_list = cursor.fetchall()
    cursor.execute("SELECT id_barbero, nombre_barbero FROM barberos WHERE activo = 1 ORDER BY nombre_barbero ASC")
    barberos_list = cursor.fetchall()
    cursor.execute("SELECT id_servicio, nombre_servicio, precio FROM servicios WHERE activo = 1 ORDER BY nombre_servicio ASC")
    servicios_list = cursor.fetchall()
    db.close()
    return render_template('nueva_cita.html', clientes=clientes_list, barberos=barberos_list, servicios=servicios_list, error=error)

@app.route('/editar_cita/<int:id_cita>', methods=['POST'])
@admin_required
def editar_cita(id_cita):
    id_cliente = request.form.get('id_cliente')
    id_barbero = request.form.get('id_barbero')
    id_servicio = request.form.get('id_servicio')
    fecha_hora = request.form.get('fecha_hora')

    if not id_cliente or not id_barbero or not id_servicio or not fecha_hora:
        flash("Todos los campos son requeridos para reprogramar.", "danger")
        return redirect(url_for('citas'))

    db = conectar_db()
    cursor = db.cursor()
    try:
        datetime.fromisoformat(fecha_hora)
    except ValueError:
        db.close()
        flash("La fecha y hora no tienen un formato válido.", "danger")
        return redirect(url_for('citas'))
    if not all((
        exists_by_id(cursor, 'clientes', 'id_cliente', id_cliente),
        exists_active_by_id(cursor, 'barberos', 'id_barbero', id_barbero),
        exists_active_by_id(cursor, 'servicios', 'id_servicio', id_servicio)
    )):
        db.close()
        flash("Selecciona un cliente, barbero y servicio válidos.", "danger")
        return redirect(url_for('citas'))
    try:
        fecha_hora = datetime.fromisoformat(fecha_hora).isoformat(timespec='minutes')
    except ValueError:
        db.close()
        flash("La fecha y hora no tienen un formato válido.", "danger")
        return redirect(url_for('citas'))
    db.execute("BEGIN IMMEDIATE")
    if appointment_conflict(cursor, id_barbero, id_servicio, fecha_hora, exclude_id=id_cita):
        db.rollback()
        db.close()
        flash("Ese barbero ya tiene una cita que se cruza con ese horario.", "warning")
        return redirect(url_for('citas'))
    cita_existente = cursor.execute("SELECT 1 FROM citas WHERE id_cita = ?", (id_cita,)).fetchone()
    if not cita_existente:
        db.close()
        abort(404)
    cursor.execute(
        "UPDATE citas SET id_cliente = ?, id_barbero = ?, id_servicio = ?, fecha_hora = ? WHERE id_cita = ?",
        (int(id_cliente), int(id_barbero), int(id_servicio), fecha_hora, id_cita)
    )
    db.commit()
    db.close()
    flash("Cita reprogramada exitosamente.", "success")
    return redirect(url_for('citas'))

@app.route('/citas/<int:id_cita>/estado', methods=['POST'])
@admin_required
def cambiar_estado_cita(id_cita):
    wants_json = request.accept_mimetypes.best == 'application/json' or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
    estado = request.form.get('estado', '').strip().lower()
    estados_validos = ('programada', 'confirmada', 'completada', 'cancelada')
    if estado not in estados_validos:
        if wants_json:
            return jsonify(ok=False, error="Estado de cita no válido."), 400
        abort(400, description="Estado de cita no válido.")
    db = conectar_db()
    db.execute("BEGIN IMMEDIATE")
    cita = db.execute("SELECT id_cita, id_barbero, id_servicio, fecha_hora FROM citas WHERE id_cita = ?", (id_cita,)).fetchone()
    if not cita:
        db.rollback()
        db.close()
        abort(404)
    if estado in ('programada', 'confirmada') and appointment_conflict(
        db.cursor(), cita['id_barbero'], cita['id_servicio'], cita['fecha_hora'], exclude_id=id_cita
    ):
        db.rollback()
        db.close()
        if wants_json:
            return jsonify(ok=False, error="No se puede activar la cita porque se cruza con otro turno de ese barbero."), 409
        flash("No se puede activar la cita porque se cruza con otro turno de ese barbero.", "warning")
        return redirect(url_for('citas'))
    db.execute("UPDATE citas SET estado = ? WHERE id_cita = ?", (estado, id_cita))
    db.commit()
    db.close()
    if wants_json:
        return jsonify(ok=True, estado=estado, id_cita=id_cita)
    flash("Estado de la cita actualizado.", "success")
    return redirect(url_for('citas'))

@app.route('/eliminar_cita/<int:id_cita>', methods=['POST'])
@admin_required
def eliminar_cita(id_cita):
    db = conectar_db()
    cursor = db.cursor()
    cursor.execute("UPDATE citas SET estado = 'cancelada' WHERE id_cita = ?", (id_cita,))
    if cursor.rowcount != 1:
        db.close()
        abort(404)
    db.commit()
    db.close()
    flash("Cita cancelada; el historial quedó conservado.", "info")
    return redirect(url_for('citas'))

# ==============================================================================
# GESTIÓN DE FACTURAS (CRUD COMPLETO Y RECIBO IMPRIMIBLE)
# ==============================================================================
@app.route('/facturas')
@admin_required
def facturas():
    db = conectar_db()
    cursor = db.cursor()
    q = request.args.get('q', '').strip()[:100]
    where = "AND (clientes.nombre_completo LIKE ? OR CAST(facturas.id_factura AS TEXT) LIKE ?)" if q else ""
    params = [f"%{q}%"] * 2 if q else []
    total = db.execute(
        f"SELECT COUNT(*) FROM facturas JOIN clientes ON facturas.id_cliente = clientes.id_cliente WHERE facturas.estado IN ('pagada','anulada') {where}",
        params
    ).fetchone()[0]
    page, total_pages, page_size, offset = pagination_state(total, request.args.get('page'))
    cursor.execute(f"""
        SELECT facturas.*, clientes.nombre_completo, COALESCE(facturas.nombre_servicio, servicios.nombre_servicio) AS nombre_servicio
        FROM facturas 
        JOIN clientes ON facturas.id_cliente = clientes.id_cliente 
        LEFT JOIN servicios ON facturas.id_servicio = servicios.id_servicio
        WHERE facturas.estado IN ('pagada', 'anulada')
        {where}
        ORDER BY facturas.id_factura DESC
        LIMIT ? OFFSET ?
    """, (*params, page_size, offset))
    facturas_list = cursor.fetchall()
    db.close()
    return render_template('facturas.html', facturas=facturas_list, search_query=q, current_page=page, total_pages=total_pages, total_rows=total)

@app.route('/nueva_factura', methods=['GET', 'POST'])
@admin_required
def nueva_factura():
    db = conectar_db()
    cursor = db.cursor()
    error = None

    if request.method == 'POST':
        id_cliente = request.form.get('id_cliente')
        id_servicio = request.form.get('id_servicio')
        metodo_pago = request.form.get('metodo_pago', 'Efectivo').strip()
        product_ids = request.form.getlist('product_ids')

        if not id_cliente or (not id_servicio and not product_ids):
            error = "Selecciona un cliente y agrega un servicio o al menos un producto."
        elif not exists_by_id(cursor, 'clientes', 'id_cliente', id_cliente) or (id_servicio and not exists_active_by_id(cursor, 'servicios', 'id_servicio', id_servicio)):
            error = "Selecciona un cliente, servicio o producto válido."
        elif metodo_pago not in ('Efectivo', 'Tarjeta de Débito', 'Tarjeta de Crédito', 'Transferencia'):
            error = "Selecciona un método de pago válido."
        else:
            db.execute("BEGIN IMMEDIATE")
            servicio = cursor.execute("SELECT precio, nombre_servicio FROM servicios WHERE id_servicio = ?", (id_servicio,)).fetchone() if id_servicio else None
            if servicio:
                try:
                    precio_servicio = positive_money(servicio['precio'])
                except (ValueError, TypeError):
                    precio_servicio = 0
                    error = "El precio configurado para el servicio no es válido."
            else:
                precio_servicio = 0
            total_pagar = precio_servicio

            lineas_producto = []
            seen_product_ids = set()
            for raw_id in product_ids:
                if error:
                    break
                try:
                    normalized_id = int(raw_id)
                except (TypeError, ValueError):
                    error = "Selecciona productos válidos del inventario."
                    break
                if normalized_id in seen_product_ids:
                    error = "Un producto no puede repetirse en el cobro."
                    break
                seen_product_ids.add(normalized_id)
                if not exists_active_by_id(cursor, 'productos', 'id_producto', raw_id):
                    error = "Selecciona productos válidos del inventario."
                    break
                try:
                    cantidad = int(request.form.get(f'cantidad_{raw_id}', '1'))
                except (TypeError, ValueError):
                    cantidad = 0
                producto = cursor.execute(
                    "SELECT id_producto, nombre_producto, precio_venta, stock FROM productos WHERE id_producto = ?",
                    (int(raw_id),)
                ).fetchone()
                if cantidad < 1 or not producto or cantidad > producto['stock']:
                    error = f"Stock insuficiente para {producto['nombre_producto'] if producto else 'el producto seleccionado'}."
                    break
                try:
                    precio = float(producto['precio_venta'])
                    if not math.isfinite(precio) or precio < 0:
                        raise ValueError('Precio de producto inválido.')
                except (ValueError, TypeError):
                    error = "Hay un precio de producto inválido en el inventario."
                    break
                lineas_producto.append((producto, cantidad, precio))
                total_pagar += precio * cantidad

            total_pagar = round(total_pagar, 2)
            if error:
                db.rollback()
            else:
                cursor.execute(
                    "INSERT INTO facturas (id_cliente, id_servicio, total_pagar, metodo_pago, precio_servicio, nombre_servicio) VALUES (?, ?, ?, ?, ?, ?)",
                    (int(id_cliente), int(id_servicio) if id_servicio else None, total_pagar, metodo_pago, precio_servicio, servicio['nombre_servicio'] if servicio else None)
                )
                id_factura = cursor.lastrowid
                for producto, cantidad, precio in lineas_producto:
                    cursor.execute(
                        "INSERT INTO factura_productos (id_factura, id_producto, nombre_producto, cantidad, precio_unitario) VALUES (?, ?, ?, ?, ?)",
                        (id_factura, producto['id_producto'], producto['nombre_producto'], cantidad, precio)
                    )
                    cursor.execute(
                        "UPDATE productos SET stock = stock - ? WHERE id_producto = ? AND stock >= ?",
                        (cantidad, producto['id_producto'], cantidad)
                    )
                    if cursor.rowcount != 1:
                        db.rollback()
                        error = "El inventario cambió durante el cobro. Revisa el stock e inténtalo de nuevo."
                        break
                if error:
                    db.rollback()
                else:
                    db.commit()
                    db.close()
                    flash("Factura registrada; el inventario se actualizó correctamente.", "success")
                    return redirect(url_for('facturas'))
    
    cursor.execute("SELECT id_cliente, nombre_completo FROM clientes ORDER BY nombre_completo ASC")
    clientes_list = cursor.fetchall()
    cursor.execute("SELECT id_servicio, nombre_servicio, precio FROM servicios WHERE activo = 1 ORDER BY nombre_servicio ASC")
    servicios_list = cursor.fetchall()
    cursor.execute("SELECT id_producto, nombre_producto, precio_venta, stock FROM productos WHERE stock > 0 AND activo = 1 ORDER BY nombre_producto COLLATE NOCASE")
    productos_list = cursor.fetchall()
    db.close()
    return render_template('nueva_factura.html', clientes=clientes_list, servicios=servicios_list, productos=productos_list, error=error)

@app.route('/factura/<int:id_factura>')
@admin_required
def ver_factura(id_factura):
    db = conectar_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT facturas.*, clientes.nombre_completo, clientes.telefono, clientes.correo,
               COALESCE(facturas.nombre_servicio, servicios.nombre_servicio) AS nombre_servicio
        FROM facturas
        JOIN clientes ON facturas.id_cliente = clientes.id_cliente
        LEFT JOIN servicios ON facturas.id_servicio = servicios.id_servicio
        WHERE facturas.id_factura = ?
    """, (id_factura,))
    factura = cursor.fetchone()
    productos_factura = db.execute(
        "SELECT nombre_producto, cantidad, precio_unitario FROM factura_productos WHERE id_factura = ? ORDER BY id_linea",
        (id_factura,)
    ).fetchall()
    db.close()

    if not factura:
        abort(404, description="Factura no encontrada.")

    return render_template('factura_detalle.html', factura=factura, productos=productos_factura)

@app.route('/eliminar_factura/<int:id_factura>', methods=['POST'])
@admin_required
def eliminar_factura(id_factura):
    db = conectar_db()
    db.execute("BEGIN IMMEDIATE")
    factura = db.execute("SELECT estado FROM facturas WHERE id_factura = ?", (id_factura,)).fetchone()
    if not factura:
        db.close()
        abort(404)
    if factura['estado'] == 'pagada':
        lineas = db.execute(
            "SELECT id_producto, cantidad FROM factura_productos WHERE id_factura = ?",
            (id_factura,)
        ).fetchall()
        for linea in lineas:
            if linea['id_producto'] is not None:
                db.execute("UPDATE productos SET stock = stock + ? WHERE id_producto = ?", (linea['cantidad'], linea['id_producto']))
        db.execute("UPDATE facturas SET estado = 'anulada' WHERE id_factura = ?", (id_factura,))
    db.commit()
    db.close()
    flash("Factura anulada. El registro se conservó y el inventario fue devuelto.", "info")
    return redirect(url_for('facturas'))

# ==============================================================================
# REPORTES Y ANÁLISIS DE NEGOCIO
# ==============================================================================
@app.route('/reportes')
@admin_required
def reportes():
    db = conectar_db()
    cursor = db.cursor()

    # Total de Ventas
    cursor.execute("SELECT SUM(total_pagar) as total FROM facturas WHERE estado = 'pagada'")
    fila_ventas = cursor.fetchone()
    ventas = fila_ventas['total'] if fila_ventas and fila_ventas['total'] else 0.0

    # Total de Citas
    cursor.execute("SELECT COUNT(*) as total FROM citas WHERE estado != 'cancelada'")
    total_citas = cursor.fetchone()['total']

    # Total de Clientes y Barberos
    cursor.execute("SELECT COUNT(*) as total FROM clientes")
    total_clientes = cursor.fetchone()['total']

    cursor.execute("SELECT COUNT(*) as total FROM barberos WHERE activo = 1")
    total_barberos = cursor.fetchone()['total']

    # Ticket Promedio
    cursor.execute("SELECT AVG(total_pagar) as promedio FROM facturas WHERE estado = 'pagada'")
    fila_promedio = cursor.fetchone()
    ticket_promedio = fila_promedio['promedio'] if fila_promedio and fila_promedio['promedio'] else 0.0

    # Servicios más populares
    cursor.execute("""
        SELECT servicios.nombre_servicio, COUNT(citas.id_cita) as cantidad
        FROM citas
        JOIN servicios ON citas.id_servicio = servicios.id_servicio
        WHERE citas.estado != 'cancelada'
        GROUP BY servicios.id_servicio
        ORDER BY cantidad DESC
        LIMIT 4
    """)
    servicios_populares = cursor.fetchall()

    # Últimas 10 facturas
    cursor.execute("""
        SELECT facturas.*, clientes.nombre_completo, COALESCE(facturas.nombre_servicio, servicios.nombre_servicio) AS nombre_servicio
        FROM facturas 
        JOIN clientes ON facturas.id_cliente = clientes.id_cliente 
        LEFT JOIN servicios ON facturas.id_servicio = servicios.id_servicio
        WHERE facturas.estado = 'pagada'
        ORDER BY facturas.id_factura DESC 
        LIMIT 10
    """)
    facturas_recientes = cursor.fetchall()
    db.close()

    return render_template(
        'reportes.html', 
        total_ventas=ventas, 
        total_citas=total_citas, 
        total_clientes=total_clientes,
        total_barberos=total_barberos,
        ticket_promedio=ticket_promedio,
        servicios_populares=servicios_populares,
        facturas=facturas_recientes
    )

# ==============================================================================
# INICIO DE LA APLICACIÓN
# ==============================================================================
if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    # Debug solo se activa si se solicita explícitamente y nunca en producción.
    debug_mode = env_flag('FLASK_DEBUG', False) and not IS_PRODUCTION
    app.run(host='0.0.0.0', port=port, debug=debug_mode)
