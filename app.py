import html
import ipaddress
import os
import re
import secrets
import socket
import sqlite3
import threading
import time
from collections import defaultdict
from datetime import datetime
from urllib.parse import urljoin, urlparse
import requests
from bs4 import BeautifulSoup
from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify

try:
    import psycopg2
except ImportError:
    psycopg2 = None

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", os.urandom(24))

DB_PATH = "vigilante.db"
DATABASE_URL = os.environ.get("DATABASE_URL")
USAR_POSTGRES = bool(DATABASE_URL and psycopg2 is not None)

# Algunas plataformas antiguas devuelven "postgres://" y psycopg2 prefiere "postgresql://"
if USAR_POSTGRES and DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

BREVO_API_KEY = os.environ.get("BREVO_API_KEY")
SENDER_EMAIL = os.environ.get("SENDER_EMAIL")

# Control de abuso (Rate Limiting en memoria por IP)
historial_ips = defaultdict(list)
MAX_ALERTAS_POR_HORA = 5
MAX_TAREAS_GLOBALES = 50

# Estado real del motor en memoria
ultima_revision = "Iniciando motor..."
ultima_revision_ts = None
ultimo_error_motor = None


def get_db():
    """Conecta a PostgreSQL si existe DATABASE_URL en Render; si no, usa SQLite."""
    if USAR_POSTGRES:
        return psycopg2.connect(DATABASE_URL)
    return sqlite3.connect(DB_PATH, timeout=15)


def ph():
    """Devuelve el marcador de parámetro correcto (%s en PostgreSQL, ? en SQLite)."""
    return "%s" if USAR_POSTGRES else "?"


def init_db():
    conn = get_db()
    c = conn.cursor()
    if USAR_POSTGRES:
        c.execute("""
            CREATE TABLE IF NOT EXISTS tareas (
                id SERIAL PRIMARY KEY,
                url TEXT NOT NULL,
                palabra_clave TEXT NOT NULL,
                email TEXT NOT NULL,
                estado TEXT DEFAULT 'Vigilando...',
                notificado INTEGER DEFAULT 0,
                token TEXT
            )
        """)
    else:
        c.execute("""
            CREATE TABLE IF NOT EXISTS tareas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                palabra_clave TEXT NOT NULL,
                email TEXT NOT NULL,
                estado TEXT DEFAULT 'Vigilando...',
                notificado INTEGER DEFAULT 0,
                token TEXT
            )
        """)
        try:
            c.execute("ALTER TABLE tareas ADD COLUMN token TEXT")
        except sqlite3.OperationalError:
            pass
    conn.commit()
    conn.close()


def ip_puede_crear_alerta(ip):
    ahora = time.time()
    historial_ips[ip] = [t for t in historial_ips[ip] if ahora - t < 3600]
    return len(historial_ips[ip]) < MAX_ALERTAS_POR_HORA


def registrar_alerta_ip(ip):
    historial_ips[ip].append(time.time())


def es_url_segura(url):
    """Protección anti-SSRF: valida esquema, longitud y resuelve la IP real."""
    if len(url) > 300:
        return False
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        host = parsed.hostname
        if not host:
            return False

        info_ips = socket.getaddrinfo(host, None)
        for item in info_ips:
            ip_str = item[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_reserved
                or ip_obj.is_link_local
                or ip_obj.is_multicast
            ):
                return False
        return True
    except Exception:
        return False


def obtener_html_seguro(url_inicial, max_saltos=3):
    """Descarga la web siguiendo hasta 3 redirecciones, validando seguridad en cada salto."""
    url_actual = url_inicial
    headers = {"User-Agent": "Mozilla/5.0 (compatible; VigiaWebBot/1.0)"}

    for _ in range(max_saltos + 1):
        if not es_url_segura(url_actual):
            return None, "Bloqueada por seguridad"

        r = requests.get(url_actual, headers=headers, timeout=10, allow_redirects=False)

        if r.status_code in (301, 302, 303, 307, 308):
            location = r.headers.get("Location")
            if not location:
                return None, "Redirección inválida"
            url_actual = urljoin(url_actual, location)
            continue

        return r.text[:500_000], None

    return None, "Demasiadas redirecciones"


def enviar_correo_brevo(destinatario, url, palabra):
    if not BREVO_API_KEY or not SENDER_EMAIL:
        print("Faltan variables BREVO_API_KEY o SENDER_EMAIL en Render.")
        return False

    palabra_segura = html.escape(palabra)
    url_segura = html.escape(url)

    endpoint = "https://api.brevo.com/v3/smtp/email"
    headers = {
        "accept": "application/json",
        "api-key": BREVO_API_KEY,
        "content-type": "application/json"
    }
    payload = {
        "sender": {"name": "VigiaWeb Alertas", "email": SENDER_EMAIL},
        "to": [{"email": destinatario}],
        "subject": f"Alerta VigiaWeb: '{palabra}' detectado",
        "htmlContent": f"""
        <div style="font-family: Arial, sans-serif; padding: 20px; border: 1px solid #e2e8f0; border-radius: 8px;">
            <h2 style="color: #2563eb;">Coincidencia encontrada en VigiaWeb</h2>
            <p>Tu monitor ha detectado la palabra clave que estabas vigilando:</p>
            <ul>
                <li><strong>Palabra clave:</strong> {palabra_segura}</li>
                <li><strong>Web vigilada:</strong> <a href="{url_segura}">{url_segura}</a></li>
            </ul>
            <p style="color: #64748b; font-size: 12px;">Aviso automático generado por VigiaWeb.</p>
        </div>
        """
    }
    try:
        resp = requests.post(endpoint, json=payload, headers=headers, timeout=10)
        return resp.status_code in (200, 201, 202)
    except Exception as e:
        print(f"Error enviando correo: {e}")
        return False


def revisar_webs():
    global ultima_revision, ultima_revision_ts, ultimo_error_motor
    p = ph()
    while True:
        try:
            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT id, url, palabra_clave, email FROM tareas WHERE notificado = 0")
            tareas = c.fetchall()

            for tarea_id, url, palabra, email in tareas:
                try:
                    contenido_html, error = obtener_html_seguro(url)

                    if error:
                        c.execute(
                            f"UPDATE tareas SET estado = {p}, notificado = 1 WHERE id = {p}",
                            (error, tarea_id)
                        )
                        continue

                    soup = BeautifulSoup(contenido_html, "html.parser")
                    texto = soup.get_text(" ", strip=True).lower()

                    if palabra.lower() in texto:
                        enviado = enviar_correo_brevo(email, url, palabra)
                        nuevo_estado = "¡Detectado y enviado por correo!" if enviado else "¡Detectado! (Error al enviar correo)"
                        c.execute(
                            f"UPDATE tareas SET estado = {p}, notificado = 1 WHERE id = {p}",
                            (nuevo_estado, tarea_id)
                        )
                    else:
                        c.execute(
                            f"UPDATE tareas SET estado = 'Vigilando (sin cambios)' WHERE id = {p}",
                            (tarea_id,)
                        )
                except Exception:
                    c.execute(
                        f"UPDATE tareas SET estado = 'Error al leer la web' WHERE id = {p}",
                        (tarea_id,)
                    )
            conn.commit()
            conn.close()
            ultima_revision = datetime.now().strftime("%H:%M:%S")
            ultima_revision_ts = time.time()
            ultimo_error_motor = None
        except Exception as e:
            ultimo_error_motor = str(e)
            print(f"Error en el bucle vigilante: {e}")

        time.sleep(60)


@app.route("/", methods=["GET", "POST"])
def index():
    p = ph()
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        palabra = request.form.get("palabra", "").strip()
        email = request.form.get("email", "").strip()

        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        if not es_url_segura(url):
            flash("Por seguridad, esa dirección web no está permitida o no existe.", "warning")
            return redirect(url_for("index"))

        if len(palabra) < 3 or len(palabra) > 80:
            flash("La palabra clave debe tener entre 3 y 80 caracteres.", "warning")
            return redirect(url_for("index"))

        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email) or len(email) > 120:
            flash("Introduce un correo electrónico válido.", "warning")
            return redirect(url_for("index"))

        ip_cliente = request.headers.get("X-Forwarded-For", request.remote_addr).split(",")[0].strip()
        if not ip_puede_crear_alerta(ip_cliente):
            flash("Has alcanzado el límite de 5 alertas válidas por hora. Espera un poco antes de añadir más.", "warning")
            return redirect(url_for("index"))

        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM tareas WHERE notificado = 0")
        activas = c.fetchone()[0]

        if activas >= MAX_TAREAS_GLOBALES:
            conn.close()
            flash("El servidor está al máximo de capacidad ahora mismo. Inténtalo más tarde.", "warning")
            return redirect(url_for("index"))

        token_tarea = secrets.token_urlsafe(16)
        c.execute(
            f"INSERT INTO tareas (url, palabra_clave, email, token) VALUES ({p}, {p}, {p}, {p})",
            (url, palabra, email, token_tarea)
        )
        conn.commit()
        conn.close()

        mis_tokens = session.get("mis_tokens", [])
        mis_tokens.append(token_tarea)
        session["mis_tokens"] = mis_tokens

        registrar_alerta_ip(ip_cliente)
        flash("Vigilancia añadida. Recibirás un correo en cuanto aparezca.", "success")
        return redirect(url_for("index"))

    mis_tokens = session.get("mis_tokens", [])
    tareas = []
    if mis_tokens:
        placeholders = ",".join([p] * len(mis_tokens))
        conn = get_db()
        c = conn.cursor()
        c.execute(
            f"SELECT id, url, palabra_clave, email, estado FROM tareas WHERE token IN ({placeholders}) AND notificado = 0 ORDER BY id DESC",
            tuple(mis_tokens)
        )
        tareas = c.fetchall()
        conn.close()

    return render_template("index.html", tareas=tareas)


@app.route("/api/tareas")
def api_tareas():
    """Endpoint JSON para actualizar la tabla de alertas activas en tiempo real sin recargar."""
    p = ph()
    mis_tokens = session.get("mis_tokens", [])
    if not mis_tokens:
        return jsonify([])

    placeholders = ",".join([p] * len(mis_tokens))
    conn = get_db()
    c = conn.cursor()
    c.execute(
        f"SELECT id, url, palabra_clave, estado FROM tareas WHERE token IN ({placeholders}) AND notificado = 0 ORDER BY id DESC",
        tuple(mis_tokens)
    )
    filas = c.fetchall()
    conn.close()

    return jsonify([
        {"id": r[0], "url": r[1], "palabra": r[2], "estado": r[3]}
        for r in filas
    ])


@app.route("/historial")
def historial():
    p = ph()
    mis_tokens = session.get("mis_tokens", [])
    tareas = []
    if mis_tokens:
        placeholders = ",".join([p] * len(mis_tokens))
        conn = get_db()
        c = conn.cursor()
        c.execute(
            f"SELECT id, url, palabra_clave, email, estado FROM tareas WHERE token IN ({placeholders}) AND notificado = 1 ORDER BY id DESC",
            tuple(mis_tokens)
        )
        tareas = c.fetchall()
        conn.close()

    return render_template("historial.html", tareas=tareas)


@app.route("/guia")
def guia():
    return render_template("guia.html")


@app.route("/estado")
def estado():
    bd_ok = True
    activas = 0
    completadas = 0
    tipo_bd = "PostgreSQL (Persistente)" if USAR_POSTGRES else "SQLite (Local)"

    try:
        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM tareas WHERE notificado = 0")
        activas = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM tareas WHERE notificado = 1")
        completadas = c.fetchone()[0]
        conn.close()
    except Exception:
        bd_ok = False

    brevo_ok = bool(BREVO_API_KEY and SENDER_EMAIL)
    segundos_desde_revision = (time.time() - ultima_revision_ts) if ultima_revision_ts else None

    # Lógica real de semáforo: ok (verde) / warning (amarillo) / error (rojo)
    if not bd_ok or ultimo_error_motor:
        nivel_estado = "error"
        titulo_estado = "Incidencia detectada en el sistema"
        detalle_estado = "Hay un problema con la base de datos o el motor de vigilancia."
    elif segundos_desde_revision is not None and segundos_desde_revision > 300:
        nivel_estado = "error"
        titulo_estado = "Motor de vigilancia detenido"
        detalle_estado = f"Han pasado {int(segundos_desde_revision // 60)} min desde el último escaneo."
    elif (segundos_desde_revision is not None and segundos_desde_revision > 180) or activas >= int(MAX_TAREAS_GLOBALES * 0.9) or not brevo_ok:
        nivel_estado = "warning"
        titulo_estado = "Sistema operativo con avisos"
        if not brevo_ok:
            detalle_estado = "Faltan las credenciales de Brevo API para el envío de correos."
        elif activas >= int(MAX_TAREAS_GLOBALES * 0.9):
            detalle_estado = "Capacidad global de alertas cerca del límite."
        else:
            detalle_estado = f"Último escaneo con retraso ({int(segundos_desde_revision // 60)} min)."
    else:
        nivel_estado = "ok"
        titulo_estado = "Todos los sistemas operativos"
        detalle_estado = f"Último escaneo del motor: {ultima_revision} (revisión automática cada 60 s)"

    return render_template(
        "estado.html",
        activas=activas,
        completadas=completadas,
        ultima_revision=ultima_revision,
        tipo_bd=tipo_bd,
        bd_ok=bd_ok,
        brevo_ok=brevo_ok,
        max_globales=MAX_TAREAS_GLOBALES,
        nivel_estado=nivel_estado,
        titulo_estado=titulo_estado,
        detalle_estado=detalle_estado,
    )


@app.route("/comprobar", methods=["GET", "POST"])
def comprobar():
    resultado = None
    url = ""
    palabra = ""

    if request.method == "POST":
        url = request.form.get("url", "").strip()
        palabra = request.form.get("palabra", "").strip()

        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        if not es_url_segura(url):
            resultado = {
                "tipo": "error",
                "titulo": "Dirección bloqueada o no válida",
                "mensaje": "Por seguridad (protección anti-SSRF), esa URL no está permitida o no resuelve a una IP pública."
            }
        elif len(palabra) < 3 or len(palabra) > 80:
            resultado = {
                "tipo": "warning",
                "titulo": "Palabra clave no válida",
                "mensaje": "La palabra clave debe tener entre 3 y 80 caracteres."
            }
        else:
            try:
                inicio = time.time()
                contenido_html, error = obtener_html_seguro(url)
                tiempo_ms = int((time.time() - inicio) * 1000)

                if error:
                    resultado = {
                        "tipo": "error",
                        "titulo": "No se pudo acceder a la web",
                        "mensaje": error,
                        "tiempo_ms": tiempo_ms
                    }
                else:
                    soup = BeautifulSoup(contenido_html, "html.parser")
                    texto = soup.get_text(" ", strip=True)
                    texto_lower = texto.lower()
                    palabra_lower = palabra.lower()

                    if palabra_lower in texto_lower:
                        idx = texto_lower.find(palabra_lower)
                        inicio_ctx = max(0, idx - 60)
                        fin_ctx = min(len(texto), idx + len(palabra) + 60)
                        contexto = texto[inicio_ctx:fin_ctx]
                        resultado = {
                            "tipo": "ok",
                            "titulo": "¡Palabra clave encontrada!",
                            "mensaje": f"VigiaWeb leyó la página correctamente en {tiempo_ms} ms y la palabra ya está presente.",
                            "contexto": f"...{contexto}...",
                            "tiempo_ms": tiempo_ms
                        }
                    else:
                        resultado = {
                            "tipo": "info",
                            "titulo": "Web accesible, palabra no encontrada",
                            "mensaje": f"VigiaWeb puede leer la página sin problema ({tiempo_ms} ms), pero '{palabra}' todavía no aparece. Es ideal para crear una alerta.",
                            "tiempo_ms": tiempo_ms
                        }
            except Exception:
                resultado = {
                    "tipo": "error",
                    "titulo": "Error al conectar con la web",
                    "mensaje": "La página tardó demasiado en responder o bloquea peticiones automáticas."
                }

    return render_template("comprobar.html", resultado=resultado, url=url, palabra=palabra)


@app.route("/eliminar/<int:tarea_id>", methods=["POST"])
def eliminar(tarea_id):
    p = ph()
    mis_tokens = session.get("mis_tokens", [])
    origen = request.args.get("origen", "index")
    destino = "historial" if origen == "historial" else "index"

    if not mis_tokens:
        return redirect(url_for(destino))

    placeholders = ",".join([p] * len(mis_tokens))
    conn = get_db()
    c = conn.cursor()
    c.execute(
        f"DELETE FROM tareas WHERE id = {p} AND token IN ({placeholders})",
        tuple([tarea_id] + mis_tokens)
    )
    conn.commit()
    conn.close()
    return redirect(url_for(destino))


init_db()
hilo = threading.Thread(target=revisar_webs, daemon=True)
hilo.start()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
