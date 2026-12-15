
import html
import ipaddress
import os
import re
import socket
import sqlite3
import threading
import time
from collections import defaultdict
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup
from flask import Flask, render_template, request, redirect, url_for, flash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", os.urandom(24))

DB_PATH = "vigilante.db"
BREVO_API_KEY = os.environ.get("BREVO_API_KEY")
SENDER_EMAIL = os.environ.get("SENDER_EMAIL")

# Control de abuso (Rate Limiting en memoria por IP)
historial_ips = defaultdict(list)
MAX_PETICIONES_POR_HORA = 5
MAX_TAREAS_GLOBALES = 50


def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS tareas (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            palabra_clave TEXT NOT NULL,
            email TEXT NOT NULL,
            estado TEXT DEFAULT 'Vigilando...',
            notificado INTEGER DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()


def ip_permitida_rate_limit(ip):
    ahora = time.time()
    # Limpiar registros de hace más de 1 hora (3600 segundos)
    historial_ips[ip] = [t for t in historial_ips[ip] if ahora - t < 3600]
    if len(historial_ips[ip]) >= MAX_PETICIONES_POR_HORA:
        return False
    historial_ips[ip].append(ahora)
    return True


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

        # Resuelve todas las IPs asociadas al dominio (evita DNS rebinding básico)
        info_ips = socket.getaddrinfo(host, None)
        for item in info_ips:
            ip_str = item[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            # Bloquea IPs privadas, locales (loopback), reservadas, multicast o enlace local (AWS/Render metadata)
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
    while True:
        try:
            conn = sqlite3.connect(DB_PATH)
            c = conn.cursor()
            c.execute("SELECT id, url, palabra_clave, email FROM tareas WHERE notificado = 0")
            tareas = c.fetchall()

            for tarea_id, url, palabra, email in tareas:
                # Revalidación SSRF justo antes de hacer la petición
                if not es_url_segura(url):
                    c.execute(
                        "UPDATE tareas SET estado = 'Bloqueada por seguridad', notificado = 1 WHERE id = ?",
                        (tarea_id,)
                    )
                    continue

                try:
                    headers = {"User-Agent": "Mozilla/5.0 (compatible; VigiaWebBot/1.0)"}
                    # allow_redirects=False evita que una web pública redirija hacia una IP interna
                    r = requests.get(url, headers=headers, timeout=10, allow_redirects=False)

                    if r.status_code in (301, 302, 303, 307, 308):
                        c.execute(
                            "UPDATE tareas SET estado = 'Redirección bloqueada (usa la URL final)', notificado = 1 WHERE id = ?",
                            (tarea_id,)
                        )
                        continue

                    # Limitar lectura a los primeros 500 KB para evitar saturar la RAM gratuita de Render
                    contenido_recortado = r.text[:500_000]
                    soup = BeautifulSoup(contenido_recortado, "html.parser")
                    texto = soup.get_text(" ", strip=True).lower()

                    if palabra.lower() in texto:
                        enviado = enviar_correo_brevo(email, url, palabra)
                        nuevo_estado = "¡Detectado y enviado por correo!" if enviado else "¡Detectado! (Error al enviar correo)"
                        c.execute(
                            "UPDATE tareas SET estado = ?, notificado = 1 WHERE id = ?",
                            (nuevo_estado, tarea_id)
                        )
                    else:
                        c.execute(
                            "UPDATE tareas SET estado = 'Vigilando (sin cambios)' WHERE id = ?",
                            (tarea_id,)
                        )
                except Exception:
                    c.execute(
                        "UPDATE tareas SET estado = 'Error al leer la web' WHERE id = ?",
                        (tarea_id,)
                    )
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Error en el bucle vigilante: {e}")

        time.sleep(60)


@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        # En Render, la IP real del visitante viene en la cabecera X-Forwarded-For
        ip_cliente = request.headers.get("X-Forwarded-For", request.remote_addr).split(",")[0].strip()

        if not ip_permitida_rate_limit(ip_cliente):
            flash("Has alcanzado el límite de 5 alertas por hora. Espera un poco antes de añadir más.")
            return redirect(url_for("index"))

        url = request.form.get("url", "").strip()
        palabra = request.form.get("palabra", "").strip()
        email = request.form.get("email", "").strip()

        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        if not es_url_segura(url):
            flash("Por seguridad, esa dirección web no está permitida o no existe.")
            return redirect(url_for("index"))

        if len(palabra) < 3 or len(palabra) > 80:
            flash("La palabra clave debe tener entre 3 y 80 caracteres.")
            return redirect(url_for("index"))

        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email) or len(email) > 120:
            flash("Introduce un correo electrónico válido.")
            return redirect(url_for("index"))

        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM tareas WHERE notificado = 0")
        activas = c.fetchone()[0]

        if activas >= MAX_TAREAS_GLOBALES:
            conn.close()
            flash("El servidor está al máximo de capacidad ahora mismo. Inténtalo más tarde.")
            return redirect(url_for("index"))

        c.execute(
            "INSERT INTO tareas (url, palabra_clave, email) VALUES (?, ?, ?)",
            (url, palabra, email)
        )
        conn.commit()
        conn.close()
        flash("Vigilancia añadida. Recibirás un correo en cuanto aparezca.")
        return redirect(url_for("index"))

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, url, palabra_clave, email, estado FROM tareas ORDER BY id DESC")
    tareas = c.fetchall()
    conn.close()
    return render_template("index.html", tareas=tareas)


@app.route("/eliminar/<int:tarea_id>", methods=["POST"])
def eliminar(tarea_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("DELETE FROM tareas WHERE id = ?", (tarea_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("index"))


init_db()
hilo = threading.Thread(target=revisar_webs, daemon=True)
hilo.start()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
