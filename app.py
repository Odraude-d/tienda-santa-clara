"""Tienda Santa Clara: servidor web simple sin dependencias externas.

Uso:
    python app.py

Se crean automáticamente:
    tienda.db           -> productos, stock y pedidos compartidos
    config.json         -> correo, WhatsApp y SMTP del dueño
    admin_password.txt  -> contraseña del dueño (guardada como hash)
    static/fotos/       -> fotos de los productos
"""

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import smtplib
import socket
import sqlite3
import time
import urllib.request
from datetime import datetime
from email.message import EmailMessage
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

BASE = Path(__file__).resolve().parent
STATIC = BASE / "static"
FOTOS = STATIC / "fotos"
DB = BASE / "tienda.db"
CONFIG_FILE = BASE / "config.json"
PASSWORD_FILE = BASE / "admin_password.txt"
FOTOS.mkdir(parents=True, exist_ok=True)

MAX_BODY = 4 * 1024 * 1024  # 4 MB
SESIONES = {}  # token -> caducidad (timestamp)
INTENTOS = {}  # ip -> (fallos, momento)
PBKDF2_ITER = 200_000

PRODUCTOS_INICIALES = [
    ("Pan de masa madre", 25, "Horneado cada mañana, corteza crujiente.", None),
    ("Café molido 250 g", 180, "Tueste medio, aroma intenso.", None),
    ("Jugo de guayaba 1 L", 60, "Natural, sin azúcar añadida.", None),
    ("Huevos (docena)", 90, "Frescos de granja local.", None),
    ("Queso blanco 500 g", 200, "Elaborado artesanalmente.", None),
    ("Agua mineral 1,5 L", 35, "Botella individual.", None),
]

ESTADOS = ("pendiente", "preparando", "entregado", "cancelado")


# ---------- Configuración ----------

def cargar_config():
    cfg = {"email": "", "whatsapp": "", "smtp": {}}
    if CONFIG_FILE.exists():
        try:
            datos = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(datos, dict):
                cfg["email"] = str(datos.get("email", "")).strip()
                cfg["whatsapp"] = re.sub(r"\D", "", str(datos.get("whatsapp", "")))
                smtp = datos.get("smtp")
                if isinstance(smtp, dict):
                    cfg["smtp"] = {
                        "servidor": str(smtp.get("servidor", "")).strip(),
                        "puerto": int(smtp.get("puerto", 587) or 587),
                        "usuario": str(smtp.get("usuario", "")).strip(),
                        "clave": str(smtp.get("clave", "")).strip(),
                        "desde": str(smtp.get("desde", "")).strip(),
                        "seguridad": str(smtp.get("seguridad", "tls")).strip(),
                    }
        except (ValueError, OSError, TypeError):
            pass
    return cfg


def guardar_config(cfg):
    CONFIG_FILE.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")


def config_publica(cfg, admin=False):
    datos = {
        "email_configurado": bool(cfg["email"] or cfg["smtp"].get("usuario")),
        "whatsapp": cfg["whatsapp"],
        "smtp_configurado": bool(cfg["smtp"].get("servidor") and cfg["smtp"].get("usuario")),
    }
    if admin:
        datos["email"] = cfg["email"]
        datos["smtp"] = {**cfg["smtp"], "clave": "********" if cfg["smtp"].get("clave") else ""}
    return datos


# ---------- Contraseña y sesiones ----------

def hash_clave(clave, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", clave.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITER)
    return f"pbkdf2_sha256${PBKDF2_ITER}${salt}${digest.hex()}"


def verificar_clave(clave, guardada):
    if guardada.startswith("pbkdf2_sha256$"):
        try:
            _, iter_str, salt, esperado = guardada.split("$", 3)
            digest = hashlib.pbkdf2_hmac("sha256", clave.encode("utf-8"), bytes.fromhex(salt), int(iter_str))
            return hmac.compare_digest(digest.hex(), esperado)
        except (ValueError, TypeError):
            return False
    return hmac.compare_digest(clave, guardada)


def cargar_clave():
    env = os.environ.get("ADMIN_PASSWORD")
    if env:
        return env.strip()
    if PASSWORD_FILE.exists():
        guardada = PASSWORD_FILE.read_text(encoding="utf-8").strip()
        if guardada:
            # Migración automática de contraseñas en texto plano de versiones anteriores
            if not guardada.startswith("pbkdf2_sha256$"):
                PASSWORD_FILE.write_text(hash_clave(guardada), encoding="utf-8")
            return guardada
    clave = secrets.token_urlsafe(9)
    PASSWORD_FILE.write_text(hash_clave(clave), encoding="utf-8")
    print(f"\n>>> Contraseña para el menú del dueño: {clave}", flush=True)
    print(f">>> Guardada como hash en {PASSWORD_FILE.name} (cámbiala desde el menú)\n", flush=True)
    return clave


CLAVE_GUARDADA = cargar_clave()


def nueva_sesion():
    token = secrets.token_urlsafe(24)
    SESIONES[token] = time.time() + 7 * 24 * 3600
    return token


def token_de_cookie(handler):
    cookie = SimpleCookie()
    cookie.load(handler.headers.get("Cookie", ""))
    morsel = cookie.get("admin_session")
    return morsel.value if morsel else ""


def es_admin(handler):
    token = token_de_cookie(handler)
    caducidad = SESIONES.get(token)
    if caducidad and caducidad > time.time():
        SESIONES[token] = time.time() + 7 * 24 * 3600
        return True
    SESIONES.pop(token, None)
    return False


def cookie_sesion(token, max_age, handler):
    seguro = os.environ.get("HTTPS") == "1" or handler.headers.get("X-Forwarded-Proto") == "https"
    extra = "; Secure" if seguro else ""
    return f"admin_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{extra}"


def ip_cliente(handler):
    return handler.client_address[0] if handler.client_address else "?"


def permite_intento(ip):
    fallos, momento = INTENTOS.get(ip, (0, 0))
    if time.time() - momento > 300:
        fallos, momento = 0, 0
    if fallos >= 5:
        return False
    INTENTOS[ip] = (fallos, momento)
    return True


def registrar_fallo(ip):
    fallos, momento = INTENTOS.get(ip, (0, 0))
    if time.time() - momento > 300:
        fallos = 0
    INTENTOS[ip] = (fallos + 1, time.time())


# ---------- Base de datos ----------

def conectar():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


def columnas(conn, tabla):
    return {fila["name"] for fila in conn.execute(f"PRAGMA table_info({tabla})").fetchall()}


def init_db():
    with conectar() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS productos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nombre TEXT NOT NULL,
                precio REAL NOT NULL,
                descripcion TEXT NOT NULL DEFAULT '',
                foto TEXT NOT NULL DEFAULT '',
                stock INTEGER,
                creado TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS pedidos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                numero TEXT NOT NULL DEFAULT '',
                producto_id INTEGER,
                producto_nombre TEXT NOT NULL,
                precio REAL NOT NULL,
                direccion TEXT NOT NULL,
                telefono TEXT NOT NULL DEFAULT '',
                nota TEXT NOT NULL DEFAULT '',
                estado TEXT NOT NULL DEFAULT 'pendiente',
                fecha TEXT NOT NULL,
                correo_enviado INTEGER NOT NULL DEFAULT 0,
                aviso_metodo TEXT NOT NULL DEFAULT ''
            )
        """)
        cols_prod = columnas(conn, "productos")
        if "stock" not in cols_prod:
            conn.execute("ALTER TABLE productos ADD COLUMN stock INTEGER")
        cols_ped = columnas(conn, "pedidos")
        for col, ddl in [
            ("numero", "TEXT NOT NULL DEFAULT ''"),
            ("telefono", "TEXT NOT NULL DEFAULT ''"),
            ("nota", "TEXT NOT NULL DEFAULT ''"),
            ("estado", "TEXT NOT NULL DEFAULT 'pendiente'"),
            ("aviso_metodo", "TEXT NOT NULL DEFAULT ''"),
        ]:
            if col not in cols_ped:
                conn.execute(f"ALTER TABLE pedidos ADD COLUMN {col} {ddl}")
        conn.execute("UPDATE pedidos SET numero = 'SC-' || printf('%04d', id) WHERE numero = '' OR numero IS NULL")
        if conn.execute("SELECT COUNT(*) FROM productos").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO productos (nombre, precio, descripcion, stock) VALUES (?, ?, ?, ?)",
                PRODUCTOS_INICIALES,
            )


def fila_producto(fila):
    return {
        "id": fila["id"],
        "nombre": fila["nombre"],
        "precio": fila["precio"],
        "descripcion": fila["descripcion"],
        "foto": fila["foto"],
        "stock": fila["stock"],
    }


def fila_pedido(fila):
    return dict(fila)


# ---------- Fotos ----------

def guardar_foto(valor, producto_id):
    """Acepta una URL de data:image, reutiliza una foto existente o devuelve ''."""
    if not valor:
        return ""
    if isinstance(valor, str) and valor.startswith("/static/fotos/"):
        nombre = Path(unquote(valor.split("/static/fotos/", 1)[1])).name
        if (FOTOS / nombre).is_file():
            return "/static/fotos/" + nombre
        return ""
    match = re.match(r"^data:image/(png|jpeg|jpg|webp|gif);base64,(.+)$", valor or "", re.DOTALL)
    if not match:
        raise ValueError("Formato de imagen no válido")
    ext = "jpg" if match.group(1) in ("jpeg", "jpg") else match.group(1)
    try:
        raw = base64.b64decode(match.group(2), validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("No se pudo leer la imagen") from exc
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("La foto supera el máximo de 2 MB")
    if not imagen_valida(raw, ext):
        raise ValueError("El archivo no parece una imagen válida")
    nombre = f"p{producto_id}_{secrets.token_hex(6)}.{ext}"
    (FOTOS / nombre).write_bytes(raw)
    return "/static/fotos/" + nombre


def imagen_valida(raw, ext):
    firmas = {
        "jpg": b"\xff\xd8\xff",
        "png": b"\x89PNG\r\n\x1a\n",
        "gif": (b"GIF87a", b"GIF89a"),
        "webp": b"RIFF",
    }
    firma = firmas.get(ext)
    if not firma:
        return False
    if isinstance(firma, tuple):
        return any(raw.startswith(f) for f in firma)
    if raw.startswith(firma):
        return True
    return ext == "webp" and raw[8:12] == b"WEBP"


def borrar_foto(url):
    if url and url.startswith("/static/fotos/"):
        nombre = Path(unquote(url.split("/static/fotos/", 1)[1])).name
        ruta = (FOTOS / nombre).resolve()
        if ruta.parent == FOTOS.resolve() and ruta.is_file():
            ruta.unlink(missing_ok=True)


# ---------- Avisos: SMTP y FormSubmit ----------

def texto_pedido(pedido):
    lineas = [
        f"Pedido {pedido['numero']} - Tienda Santa Clara",
        "",
        "Producto: " + pedido["producto_nombre"],
        "Precio: " + str(pedido["precio"]) + " CUP",
        "Dirección: " + pedido["direccion"],
        "Teléfono: " + pedido["telefono"],
    ]
    if pedido["nota"]:
        lineas.append("Nota: " + pedido["nota"])
    lineas.append("Fecha: " + pedido["fecha"])
    return "\n".join(lineas)


def enviar_smtp(cfg, pedido):
    smtp = cfg["smtp"]
    if not (smtp.get("servidor") and smtp.get("usuario") and smtp.get("clave")):
        return False
    asunto = f"Pedido {pedido['numero']}: {pedido['producto_nombre']} - Tienda Santa Clara"
    mensaje = EmailMessage()
    mensaje["Subject"] = asunto
    mensaje["From"] = smtp.get("desde") or smtp["usuario"]
    mensaje["To"] = cfg["email"] or smtp["usuario"]
    mensaje.set_content(texto_pedido(pedido))
    servidor, puerto = smtp["servidor"], smtp["puerto"]
    try:
        if puerto == 465:
            with smtplib.SMTP_SSL(servidor, puerto, timeout=15) as s:
                s.login(smtp["usuario"], smtp["clave"])
                s.send_message(mensaje)
        else:
            with smtplib.SMTP(servidor, puerto, timeout=15) as s:
                s.ehlo()
                if smtp.get("seguridad", "tls") == "tls":
                    s.starttls()
                    s.ehlo()
                s.login(smtp["usuario"], smtp["clave"])
                s.send_message(mensaje)
        return True
    except Exception as exc:
        print("Aviso: error SMTP:", exc)
        return False


def enviar_formsubmit(email, pedido):
    if not email:
        return False
    asunto = f"Pedido {pedido['numero']}: {pedido['producto_nombre']} - Tienda Santa Clara"
    datos = {
        "_subject": asunto,
        "_template": "table",
        "_captcha": "false",
        "Pedido": pedido["numero"],
        "Producto": pedido["producto_nombre"],
        "Precio": f"{pedido['precio']} CUP",
        "Dirección": pedido["direccion"],
        "Teléfono": pedido["telefono"],
        "Nota": pedido["nota"],
        "Fecha": pedido["fecha"],
    }
    req = urllib.request.Request(
        f"https://formsubmit.co/ajax/{email}",
        data=json.dumps(datos, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            return json.loads(resp.read().decode("utf-8")).get("success") == "true"
    except Exception as exc:
        print("Aviso: error FormSubmit:", exc)
        return False


def enviar_aviso(cfg, pedido):
    """Prioriza SMTP propio; si falla o no hay, usa FormSubmit."""
    if enviar_smtp(cfg, pedido):
        return True, "smtp"
    if cfg["email"] and enviar_formsubmit(cfg["email"], pedido):
        return True, "formsubmit"
    return False, ""


# ---------- Servidor HTTP ----------

class Handler(BaseHTTPRequestHandler):
    def log_message(self, formato, *args):
        print(f"[{self.log_date_time_string()}] {formato % args}")

    def responder(self, code, datos, cookie=None):
        cuerpo = json.dumps(datos, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(cuerpo)

    def leer_json(self):
        try:
            largo = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Content-Length inválido")
        if largo <= 0 or largo > MAX_BODY:
            raise ValueError("Petición vacía o demasiado grande")
        return json.loads(self.rfile.read(largo).decode("utf-8"))

    def servir_archivo(self, ruta):
        if not ruta.is_file():
            self.send_error(404, "No encontrado")
            return
        tipo = mimetypes.guess_type(str(ruta))[0] or "application/octet-stream"
        if tipo.startswith("text/"):
            tipo += "; charset=utf-8"
        datos = ruta.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(datos)))
        self.send_header("Cache-Control", "no-cache" if ruta.name == "index.html" else "public, max-age=3600")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(datos)

    def do_GET(self):
        ruta_url = urlparse(self.path).path
        try:
            if ruta_url in ("/", "/index.html"):
                self.servir_archivo(BASE / "index.html")
            elif ruta_url.startswith("/static/"):
                destino = (BASE / unquote(ruta_url.lstrip("/"))).resolve()
                if not destino.is_relative_to(BASE) or not destino.is_file():
                    self.send_error(404, "No encontrado")
                else:
                    self.servir_archivo(destino)
            elif ruta_url == "/api/productos":
                with conectar() as conn:
                    filas = conn.execute("SELECT * FROM productos ORDER BY id DESC").fetchall()
                self.responder(200, {"productos": [fila_producto(f) for f in filas]})
            elif ruta_url == "/api/sesion":
                self.responder(200, {"autenticado": es_admin(self)})
            elif ruta_url == "/api/config":
                self.responder(200, config_publica(cargar_config(), es_admin(self)))
            elif ruta_url == "/api/pedidos":
                if not es_admin(self):
                    self.responder(401, {"error": "No autorizado"})
                    return
                with conectar() as conn:
                    filas = conn.execute("SELECT * FROM pedidos ORDER BY id DESC LIMIT 100").fetchall()
                self.responder(200, {"pedidos": [fila_pedido(f) for f in filas]})
            else:
                self.send_error(404, "No encontrado")
        except Exception as exc:
            print("Error en GET:", exc)
            self.responder(500, {"error": "Error interno"})

    def do_POST(self):
        global CLAVE_GUARDADA
        ruta_url = urlparse(self.path).path
        try:
            datos = self.leer_json()
        except Exception as exc:
            self.responder(400, {"error": str(exc)})
            return

        try:
            if ruta_url == "/api/login":
                ip = ip_cliente(self)
                if not permite_intento(ip):
                    self.responder(429, {"error": "Demasiados intentos. Espera 5 minutos."})
                    return
                clave = str(datos.get("password", ""))
                if verificar_clave(clave, CLAVE_GUARDADA):
                    INTENTOS.pop(ip, None)
                    self.responder(200, {"ok": True}, cookie=cookie_sesion(nueva_sesion(), 604800, self))
                else:
                    registrar_fallo(ip)
                    self.responder(401, {"error": "Contraseña incorrecta"})
            elif ruta_url == "/api/logout":
                SESIONES.pop(token_de_cookie(self), None)
                self.responder(200, {"ok": True}, cookie=cookie_sesion("", 0, self))
            elif ruta_url == "/api/cambiar_clave":
                if not es_admin(self):
                    self.responder(401, {"error": "No autorizado"})
                    return
                actual, nueva = str(datos.get("actual", "")), str(datos.get("nueva", ""))
                if not verificar_clave(actual, CLAVE_GUARDADA):
                    self.responder(400, {"error": "La contraseña actual no coincide"})
                    return
                if len(nueva) < 6:
                    self.responder(400, {"error": "La nueva contraseña debe tener al menos 6 caracteres"})
                    return
                CLAVE_GUARDADA = hash_clave(nueva)
                PASSWORD_FILE.write_text(CLAVE_GUARDADA, encoding="utf-8")
                SESIONES.clear()
                self.responder(200, {"ok": True}, cookie=cookie_sesion("", 0, self))
            elif ruta_url == "/api/config":
                if not es_admin(self):
                    self.responder(401, {"error": "No autorizado"})
                    return
                cfg = cargar_config()
                cfg["email"] = str(datos.get("email", "")).strip()
                cfg["whatsapp"] = re.sub(r"\D", "", str(datos.get("whatsapp", "")))
                smtp = datos.get("smtp") if isinstance(datos.get("smtp"), dict) else {}
                cfg["smtp"] = {
                    "servidor": str(smtp.get("servidor", "")).strip(),
                    "puerto": int(smtp.get("puerto", 587) or 587),
                    "usuario": str(smtp.get("usuario", "")).strip(),
                    "clave": str(smtp.get("clave", "")).strip() or cfg["smtp"].get("clave", ""),
                    "desde": str(smtp.get("desde", "")).strip(),
                    "seguridad": "ssl" if int(smtp.get("puerto", 587) or 587) == 465 else "tls",
                }
                if cfg["email"] and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", cfg["email"]):
                    self.responder(400, {"error": "Correo no válido"})
                    return
                guardar_config(cfg)
                self.responder(200, config_publica(cfg, True))
            elif ruta_url == "/api/productos":
                if not es_admin(self):
                    self.responder(401, {"error": "No autorizado"})
                    return
                nombre = str(datos.get("nombre", "")).strip()
                precio = float(datos.get("precio"))
                descripcion = str(datos.get("descripcion", "")).strip()
                stock = datos.get("stock")
                stock = None if stock in (None, "") else int(stock)
                if not nombre or len(nombre) > 100 or precio < 0 or (stock is not None and stock < 0):
                    self.responder(400, {"error": "Nombre, precio o stock no válido"})
                    return
                with conectar() as conn:
                    cur = conn.execute(
                        "INSERT INTO productos (nombre, precio, descripcion, stock) VALUES (?, ?, ?, ?)",
                        (nombre, precio, descripcion[:500], stock),
                    )
                    pid = cur.lastrowid
                    foto = guardar_foto(datos.get("foto", ""), pid)
                    conn.execute("UPDATE productos SET foto = ? WHERE id = ?", (foto, pid))
                    fila = conn.execute("SELECT * FROM productos WHERE id = ?", (pid,)).fetchone()
                self.responder(201, {"producto": fila_producto(fila)})
            elif ruta_url == "/api/pedidos":
                producto_id = datos.get("producto_id")
                direccion = str(datos.get("direccion", "")).strip()
                telefono = re.sub(r"\D", "", str(datos.get("telefono", "")))
                nota = str(datos.get("nota", "")).strip()
                if not direccion or len(direccion) > 500:
                    self.responder(400, {"error": "Escribe tu dirección"})
                    return
                if len(telefono) < 6 or len(telefono) > 20:
                    self.responder(400, {"error": "Escribe un teléfono de contacto válido"})
                    return
                cfg = cargar_config()
                with conectar() as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    fila = conn.execute("SELECT * FROM productos WHERE id = ?", (producto_id,)).fetchone()
                    if fila is None:
                        conn.rollback()
                        self.responder(404, {"error": "Producto no disponible"})
                        return
                    if fila["stock"] is not None and fila["stock"] <= 0:
                        conn.rollback()
                        self.responder(409, {"error": "Este producto está agotado"})
                        return
                    fecha = datetime.now().strftime("%d/%m/%Y %H:%M")
                    cur = conn.execute(
                        """INSERT INTO pedidos
                           (producto_id, producto_nombre, precio, direccion, telefono, nota, fecha)
                           VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        (fila["id"], fila["nombre"], fila["precio"], direccion, telefono, nota[:500], fecha),
                    )
                    numero = f"SC-{cur.lastrowid:04d}"
                    conn.execute("UPDATE pedidos SET numero = ? WHERE id = ?", (numero, cur.lastrowid))
                    if fila["stock"] is not None:
                        conn.execute("UPDATE productos SET stock = stock - 1 WHERE id = ?", (fila["id"],))
                    pedido = {
                        "numero": numero,
                        "producto_id": fila["id"],
                        "producto_nombre": fila["nombre"],
                        "precio": fila["precio"],
                        "direccion": direccion,
                        "telefono": telefono,
                        "nota": nota[:500],
                        "fecha": fecha,
                    }
                    enviado, metodo = enviar_aviso(cfg, pedido)
                    conn.execute(
                        "UPDATE pedidos SET correo_enviado = ?, aviso_metodo = ? WHERE id = ?",
                        (int(enviado), metodo, cur.lastrowid),
                    )
                    conn.commit()
                self.responder(200, {
                    "ok": True,
                    "numero": numero,
                    "correo_enviado": enviado,
                    "metodo": metodo,
                    "email": cfg["email"] if not enviado else None,
                    "whatsapp": cfg["whatsapp"],
                    "pedido": pedido,
                })
            else:
                self.send_error(404, "No encontrado")
        except (ValueError, TypeError) as exc:
            self.responder(400, {"error": str(exc)})
        except Exception as exc:
            print("Error en POST:", exc)
            self.responder(500, {"error": "Error interno"})

    def do_PUT(self):
        ruta_url = urlparse(self.path).path
        match = re.fullmatch(r"/api/productos/(\d+)", ruta_url)
        estado = re.fullmatch(r"/api/pedidos/(\d+)/estado", ruta_url)
        if estado:
            if not es_admin(self):
                self.responder(401, {"error": "No autorizado"})
                return
            pid = int(estado.group(1))
            try:
                datos = self.leer_json()
                nuevo = str(datos.get("estado", ""))
                if nuevo not in ESTADOS:
                    self.responder(400, {"error": "Estado no válido"})
                    return
                with conectar() as conn:
                    cur = conn.execute("UPDATE pedidos SET estado = ? WHERE id = ?", (nuevo, pid))
                    if cur.rowcount == 0:
                        self.responder(404, {"error": "Pedido no encontrado"})
                        return
                    fila = conn.execute("SELECT * FROM pedidos WHERE id = ?", (pid,)).fetchone()
                self.responder(200, {"pedido": fila_pedido(fila)})
            except Exception as exc:
                self.responder(400, {"error": str(exc)})
            return
        if not match:
            self.send_error(404, "No encontrado")
            return
        if not es_admin(self):
            self.responder(401, {"error": "No autorizado"})
            return
        pid = int(match.group(1))
        try:
            datos = self.leer_json()
            nombre = str(datos.get("nombre", "")).strip()
            precio = float(datos.get("precio"))
            descripcion = str(datos.get("descripcion", "")).strip()
            stock = datos.get("stock")
            stock = None if stock in (None, "") else int(stock)
            if not nombre or len(nombre) > 100 or precio < 0 or (stock is not None and stock < 0):
                self.responder(400, {"error": "Nombre, precio o stock no válido"})
                return
            with conectar() as conn:
                fila = conn.execute("SELECT * FROM productos WHERE id = ?", (pid,)).fetchone()
                if fila is None:
                    self.responder(404, {"error": "Producto no encontrado"})
                    return
                foto_nueva = guardar_foto(datos.get("foto", ""), pid)
                conn.execute(
                    "UPDATE productos SET nombre = ?, precio = ?, descripcion = ?, stock = ?, foto = ? WHERE id = ?",
                    (nombre, precio, descripcion[:500], stock, foto_nueva, pid),
                )
                if fila["foto"] and fila["foto"] != foto_nueva:
                    borrar_foto(fila["foto"])
                actualizada = conn.execute("SELECT * FROM productos WHERE id = ?", (pid,)).fetchone()
            self.responder(200, {"producto": fila_producto(actualizada)})
        except (ValueError, TypeError) as exc:
            self.responder(400, {"error": str(exc)})
        except Exception as exc:
            print("Error en PUT:", exc)
            self.responder(500, {"error": "Error interno"})

    def do_DELETE(self):
        ruta_url = urlparse(self.path).path
        prod = re.fullmatch(r"/api/productos/(\d+)", ruta_url)
        ped = re.fullmatch(r"/api/pedidos/(\d+)", ruta_url)
        if not prod and not ped:
            self.send_error(404, "No encontrado")
            return
        if not es_admin(self):
            self.responder(401, {"error": "No autorizado"})
            return
        if prod:
            pid = int(prod.group(1))
            with conectar() as conn:
                fila = conn.execute("SELECT * FROM productos WHERE id = ?", (pid,)).fetchone()
                if fila is None:
                    self.responder(404, {"error": "Producto no encontrado"})
                    return
                conn.execute("DELETE FROM productos WHERE id = ?", (pid,))
            borrar_foto(fila["foto"])
        else:
            pid = int(ped.group(1))
            with conectar() as conn:
                cur = conn.execute("DELETE FROM pedidos WHERE id = ?", (pid,))
                if cur.rowcount == 0:
                    self.responder(404, {"error": "Pedido no encontrado"})
                    return
        self.responder(200, {"ok": True})


def main():
    init_db()
    puerto = int(os.environ.get("PORT", "8000"))
    servidor = ThreadingHTTPServer(("0.0.0.0", puerto), Handler)
    try:
        ip_local = socket.gethostbyname(socket.gethostname())
    except OSError:
        ip_local = "127.0.0.1"
    print(f"\nTienda Santa Clara lista en:")
    print(f"  En este equipo:  http://localhost:{puerto}")
    print(f"  En tu red Wi-Fi: http://{ip_local}:{puerto}")
    print("  Pulsa Ctrl+C para detener el servidor.\n", flush=True)
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor detenido.")
    finally:
        servidor.server_close()


if __name__ == "__main__":
    main()
