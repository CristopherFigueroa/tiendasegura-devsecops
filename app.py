"""
TiendaSegura - Aplicacion web endurecida
OCY1102 Ciberseguridad en Desarrollo - Evaluacion Parcial 3 - Duoc UC
"""
import base64
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import socket
import sqlite3
import subprocess
from urllib.parse import urlparse

import requests
from flask import Flask, g, jsonify, make_response, redirect, render_template_string, request, session
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Configuracion segura
# ---------------------------------------------------------------------------
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cambia-esta-clave-en-produccion-local")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"
app.config["DEBUG"] = False

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "tienda.db")
FACTURAS_DIR = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "facturas"))

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "AdminSegura#2026")
API_KEY_PAGOS = os.environ.get("API_KEY_PAGOS", "demo_pagos_no_sensible")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("tiendasegura")

# Metricas para Prometheus / Grafana (endpoint /metrics)
metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Informacion de la aplicacion", version="1.1.0")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")

HOST_REGEX = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*$")


# ---------------------------------------------------------------------------
# Base de datos
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def hash_password(texto):
    salt = app.config["SECRET_KEY"].encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", texto.encode("utf-8"), salt, 100000).hex()


def verificar_password(texto, almacenado):
    calculado = hash_password(texto)
    return hmac.compare_digest(calculado, almacenado)


def init_db():
    os.makedirs(FACTURAS_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript(
        """
        DROP TABLE IF EXISTS usuarios;
        DROP TABLE IF EXISTS productos;
        DROP TABLE IF EXISTS comentarios;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT, password TEXT,
                               email TEXT, rut TEXT, tarjeta TEXT, rol TEXT);
        CREATE TABLE productos (id INTEGER PRIMARY KEY, nombre TEXT, precio INTEGER);
        CREATE TABLE comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
        """
    )
    usuarios = [
        (1, ADMIN_USER, hash_password(ADMIN_PASS), "admin@tiendasegura.cl", "11.111.111-1", "************1111", "admin"),
        (2, "jperez", hash_password("Jperez#2026"), "jperez@correo.cl", "12.345.678-9", "************0004", "cliente"),
        (3, "mgonzalez", hash_password("Mgonzalez#2026"), "mgonzalez@correo.cl", "9.876.543-2", "************0009", "cliente"),
    ]
    c.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?,?,?)", usuarios)
    productos = [
        (1, "Zapatilla Running", 49990),
        (2, "Zapato Formal", 59990),
        (3, "Sandalia Verano", 19990),
        (4, "Bota Trekking", 89990),
    ]
    c.executemany("INSERT INTO productos VALUES (?,?,?)", productos)
    conn.commit()
    conn.close()
    for i in (1, 2, 3):
        with open(os.path.join(FACTURAS_DIR, f"factura_{i}.txt"), "w", encoding="utf-8") as f:
            f.write(f"Factura N° {1000 + i} - TiendaSegura\n")


# ---------------------------------------------------------------------------
# Cabeceras HTTP de seguridad
# ---------------------------------------------------------------------------
@app.after_request
def aplicar_cabeceras_seguridad(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    if "Server" in response.headers:
        del response.headers["Server"]
    if request.endpoint in ("login", "perfil", "admin_usuarios", "config_pagos"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"
    return response


@app.errorhandler(404)
def no_encontrado(_err):
    return pagina("<p>Recurso no encontrado.</p>"), 404


@app.errorhandler(500)
def error_interno(_err):
    log.error("Error interno en la aplicacion")
    return pagina("<p>Error interno del servidor.</p>"), 500


# ---------------------------------------------------------------------------
# Plantillas
# ---------------------------------------------------------------------------
BASE = """
<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TiendaSegura</title></head>
<body>
<h1>TiendaSegura</h1>
<nav><a href="/">Inicio</a> | <a href="/buscar">Buscar</a> | <a href="/comentarios">Comentarios</a> |
<a href="/diagnostico">Diagnóstico</a> | <a href="/preferencias">Preferencias</a> |
<a href="/vista-previa">Vista previa</a> | <a href="/login">Login</a> | <a href="/logout">Salir</a></nav>
<hr>
{{ contenido | safe }}
</body></html>
"""


def pagina(html_seguro):
    return render_template_string(BASE, contenido=html_seguro)


def es_host_seguro(host):
    if not host or len(host) > 253:
        return False
    host_limpio = host.strip().lower()
    if host_limpio in ("localhost", "host.docker.internal"):
        return False
    try:
        ip_obj = ipaddress.ip_address(host_limpio)
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return bool(HOST_REGEX.match(host_limpio))


def es_url_externa_segura(url_texto):
    try:
        parsed = urlparse(url_texto.strip())
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    hostname = parsed.hostname.lower()
    if hostname in ("localhost", "host.docker.internal"):
        return False
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            return False
    except ValueError:
        if not HOST_REGEX.match(hostname):
            return False
        try:
            infos = socket.getaddrinfo(hostname, None)
            for info in infos:
                ip_str = info[4][0]
                ip_res = ipaddress.ip_address(ip_str)
                if (
                    ip_res.is_private
                    or ip_res.is_loopback
                    or ip_res.is_link_local
                    or ip_res.is_multicast
                    or ip_res.is_reserved
                    or ip_res.is_unspecified
                ):
                    return False
        except socket.gaierror:
            return False
    return True


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------
@app.route("/")
def inicio():
    usuario = html.escape(str(session.get("usuario", "visitante")))
    return pagina(f"<p>Bienvenido, {usuario}.</p><p>Tu tienda de calzado favorita.</p>")


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return pagina(
            """<form method="post">
            Usuario: <input name="usuario" required><br>
            Contraseña: <input name="password" type="password" required><br>
            <button>Ingresar</button></form>"""
        )

    usuario = request.form.get("usuario", "").strip()
    password = request.form.get("password", "")
    log.info("Intento de login para usuario=%s", html.escape(usuario))

    fila = get_db().execute(
        "SELECT id, usuario, password, rol FROM usuarios WHERE usuario = ?",
        (usuario,),
    ).fetchone()

    if fila and verificar_password(password, fila["password"]):
        LOGIN_OK.inc()
        session.clear()
        session["usuario"] = fila["usuario"]
        session["id"] = fila["id"]
        session["rol"] = fila["rol"]
        resp = make_response(redirect(f"/perfil/{fila['id']}"))
        resp.set_cookie(
            "recordar_usuario",
            fila["usuario"],
            httponly=True,
            samesite="Lax",
            secure=app.config["SESSION_COOKIE_SECURE"],
        )
        return resp

    LOGIN_FAIL.inc()
    return pagina(f"<p>Usuario {html.escape(usuario)} o contraseña incorrecta.</p>"), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/perfil/<int:user_id>")
def perfil(user_id):
    if "id" not in session:
        return redirect("/login")
    if session.get("rol") != "admin" and session.get("id") != user_id:
        return pagina("<p>Acceso denegado.</p>"), 403
    fila = get_db().execute(
        "SELECT id, usuario, email, rut, tarjeta, rol FROM usuarios WHERE id = ?",
        (user_id,),
    ).fetchone()
    if not fila:
        return pagina("<p>No existe.</p>"), 404
    return pagina(
        f"<h2>Perfil de {html.escape(fila['usuario'])}</h2>"
        f"<p>Email: {html.escape(fila['email'])}</p>"
        f"<p>RUT: {html.escape(fila['rut'])}</p>"
        f"<p>Tarjeta: {html.escape(fila['tarjeta'])}</p>"
        f"<p>Rol: {html.escape(fila['rol'])}</p>"
        f"<p><a href='/factura?archivo=factura_{int(fila['id'])}.txt'>Ver factura</a></p>"
    )


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "")
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE ? ESCAPE '\\'",
        (f"%{q}%",),
    ).fetchall()
    items = "".join(
        f"<li>{html.escape(str(f['nombre']))} - ${int(f['precio'])}</li>" for f in filas
    )
    q_escapado = html.escape(q, quote=True)
    return pagina(
        f"""<form><input name="q" value="{q_escapado}"><button>Buscar</button></form>
        <p>Resultados para: {html.escape(q)}</p><ul>{items}</ul>"""
    )


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        autor = request.form.get("autor", "anónimo").strip() or "anónimo"
        texto = request.form.get("texto", "").strip()
        if texto:
            db.execute(
                "INSERT INTO comentarios (autor, texto) VALUES (?, ?)",
                (autor[:80], texto[:500]),
            )
            db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios ORDER BY id DESC").fetchall()
    lista = "".join(
        f"<li><b>{html.escape(str(f['autor']))}</b>: {html.escape(str(f['texto']))}</li>"
        for f in filas
    )
    return pagina(
        f"""<form method="post">Nombre: <input name="autor"><br>
        Comentario: <textarea name="texto"></textarea><br><button>Publicar</button></form>
        <ul>{lista}</ul>"""
    )


@app.route("/diagnostico")
def diagnostico():
    host = request.args.get("host")
    if not host:
        return pagina('<form>Host a verificar: <input name="host"><button>Ping</button></form>')
    if not es_host_seguro(host):
        return pagina("<p>Host no válido o no permitido.</p>"), 400
    opcion = "-n" if os.name == "nt" else "-c"
    try:
        salida = subprocess.check_output(
            ["ping", opcion, "1", host.strip()],
            shell=False,
            stderr=subprocess.STDOUT,
            timeout=5,
        ).decode(errors="ignore")
    except subprocess.SubprocessError:
        return pagina("<p>No fue posible completar la verificación de red.</p>"), 400
    return pagina(f"<pre>{html.escape(salida[:2000])}</pre>")


@app.route("/factura")
def factura():
    if "id" not in session:
        return redirect("/login")
    archivo = request.args.get("archivo", "")
    if not archivo:
        return pagina("<p>Archivo no especificado.</p>"), 400
    ruta_objetivo = os.path.realpath(os.path.join(FACTURAS_DIR, archivo))
    if os.path.commonpath([FACTURAS_DIR, ruta_objetivo]) != FACTURAS_DIR or not os.path.isfile(ruta_objetivo):
        return pagina("<p>Archivo no permitido o inexistente.</p>"), 403
    with open(ruta_objetivo, "r", encoding="utf-8") as f:
        contenido = f.read()
    return pagina(f"<pre>{html.escape(contenido)}</pre>")


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    ejemplo_obj = {"tema": "oscuro", "idioma": "es"}
    ejemplo = base64.b64encode(json.dumps(ejemplo_obj).encode("utf-8")).decode("ascii")
    if request.method == "POST":
        datos = request.form.get("datos", "").strip()
        try:
            raw = base64.b64decode(datos, validate=True).decode("utf-8")
            prefs = json.loads(raw)
        except Exception:
            return pagina("<p>Formato de preferencias inválido.</p>"), 400
        if not isinstance(prefs, dict):
            return pagina("<p>Estructura de preferencias no válida.</p>"), 400
        prefs_seguras = {}
        if "tema" in prefs and prefs["tema"] in ("claro", "oscuro"):
            prefs_seguras["tema"] = prefs["tema"]
        if "idioma" in prefs and prefs["idioma"] in ("es", "en"):
            prefs_seguras["idioma"] = prefs["idioma"]
        return pagina(f"<p>Preferencias importadas: {html.escape(json.dumps(prefs_seguras))}</p>")
    return pagina(
        f"""<form method="post">Pega tus preferencias exportadas:<br>
        <textarea name="datos" cols="60">{ejemplo}</textarea><br><button>Importar</button></form>"""
    )


@app.route("/vista-previa")
def vista_previa():
    url = request.args.get("url", "").strip()
    if not url:
        return pagina('<form>URL de imagen del producto: <input name="url"><button>Ver</button></form>')
    if not es_url_externa_segura(url):
        return pagina("<p>URL no permitida por política de seguridad.</p>"), 400
    try:
        r = requests.get(url, timeout=5, allow_redirects=False)
    except requests.RequestException:
        return pagina("<p>No se pudo obtener la vista previa remota.</p>"), 400
    return pagina(
        f"<p>Código {int(r.status_code)}</p><pre>{html.escape(r.text[:2000])}</pre>"
    )


@app.route("/admin/usuarios")
def admin_usuarios():
    if "id" not in session:
        return redirect("/login")
    if session.get("rol") != "admin":
        return pagina("<p>Acceso denegado</p>"), 403
    filas = get_db().execute("SELECT id, usuario, email, rol FROM usuarios").fetchall()
    lista = "".join(
        f"<li>{html.escape(str(dict(f)))}</li>" for f in filas
    )
    return pagina(f"<h2>Usuarios</h2><ul>{lista}</ul>")


@app.route("/api/pagos/config")
def config_pagos():
    if "id" not in session or session.get("rol") != "admin":
        return jsonify({"error": "acceso_denegado"}), 403
    return jsonify({"api_key_configurada": bool(API_KEY_PAGOS), "ambiente": "produccion"})


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=False)