from flask import Flask, request, render_template_string, redirect, url_for
import sqlite3
import hashlib
import requests
from bs4 import BeautifulSoup
from apscheduler.schedulers.background import BackgroundScheduler
import atexit

app = Flask(__name__)
DB_PATH = "vigilante.db"

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
}

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS vigilancias (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            tema TEXT NOT NULL,
            palabra_clave TEXT,
            huella TEXT,
            palabra_presente INTEGER DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()

init_db()

def analizar_web(url, palabra_clave=""):
    r = requests.get(url, headers=HEADERS, timeout=15)
    r.raise_for_status()
    sopa = BeautifulSoup(r.text, "html.parser")
    for etiqueta in sopa(["script", "style"]):
        etiqueta.decompose()
    texto = " ".join(sopa.get_text().split())
    huella = hashlib.sha256(texto.encode("utf-8")).hexdigest()
    presente = 1 if (palabra_clave and palabra_clave.lower() in texto.lower()) else 0
    return huella, presente

def enviar_notificacion(tema, titulo, mensaje):
    try:
        requests.post(
            f"https://ntfy.sh/{tema}",
            data=mensaje.encode("utf-8"),
            headers={"Title": titulo},
            timeout=10
        )
    except Exception as e:
        print(f"[Error ntfy] {e}")

def revisar_todo():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, url, tema, palabra_clave, huella, palabra_presente FROM vigilancias")
    filas = c.fetchall()

    for fila in filas:
        item_id, url, tema, palabra, huella_anterior, presente_anterior = fila
        try:
            huella_actual, presente_actual = analizar_web(url, palabra or "")
            if palabra:
                if presente_actual != presente_anterior:
                    estado = "¡HA APARECIDO" if presente_actual == 1 else "HA DESAPARECIDO"
                    mensaje = f"{estado} '{palabra}' en:\n{url}"
                    enviar_notificacion(tema, "Alerta de Palabra Clave", mensaje)
                    c.execute("UPDATE vigilancias SET palabra_presente = ? WHERE id = ?", (presente_actual, item_id))
            else:
                if huella_actual != huella_anterior:
                    mensaje = f"¡Cambio detectado en la página!\n{url}"
                    enviar_notificacion(tema, "Cambio en Web", mensaje)
                    c.execute("UPDATE vigilancias SET huella = ? WHERE id = ?", (huella_actual, item_id))
        except Exception as e:
            print(f"[Error revisando {url}]: {e}")

    conn.commit()
    conn.close()

scheduler = BackgroundScheduler()
scheduler.add_job(func=revisar_todo, trigger="interval", minutes=5)
scheduler.start()
atexit.register(lambda: scheduler.shutdown())

HTML_PAGINA = """
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VigiaWeb — Alertas Sin Límites</title>
    <style>
        body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 0; }
        .container { max-width: 820px; margin: 0 auto; padding: 40px 20px; }
        .badge { display: inline-block; background: #1e293b; color: #38bdf8; padding: 6px 14px; border-radius: 999px; font-size: 13px; font-weight: 600; border: 1px solid #334155; }
        h1 { font-size: 36px; margin: 16px 0 10px; line-height: 1.15; }
        p.sub { color: #94a3b8; font-size: 17px; margin-bottom: 30px; }
        .card { background: #1e293b; border: 1px solid #334155; border-radius: 16px; padding: 26px; margin-bottom: 24px; }
        label { display: block; font-size: 14px; font-weight: 600; margin-bottom: 6px; color: #cbd5e1; }
        input { width: 100%; box-sizing: border-box; padding: 13px; border-radius: 10px; border: 1px solid #475569; background: #0f172a; color: #fff; font-size: 15px; margin-bottom: 16px; }
        input:focus { outline: none; border-color: #38bdf8; }
        button.btn-primary { background: #38bdf8; color: #0f172a; font-weight: 700; font-size: 16px; border: none; padding: 14px 24px; border-radius: 10px; cursor: pointer; width: 100%; }
        button.btn-primary:hover { background: #7dd3fc; }
        .alert { background: #064e3b; border: 1px solid #10b981; color: #a7f3d0; padding: 14px; border-radius: 10px; margin-bottom: 20px; }
        .alert-err { background: #7f1d1d; border: 1px solid #ef4444; color: #fecaca; padding: 14px; border-radius: 10px; margin-bottom: 20px; }
        .item { display: flex; justify-content: space-between; align-items: center; padding: 14px 0; border-bottom: 1px solid #334155; gap: 12px; }
        .item:last-child { border-bottom: none; }
        .tag { background: #0f172a; border: 1px solid #475569; color: #38bdf8; font-size: 12px; padding: 3px 8px; border-radius: 6px; }
        .btn-del { background: transparent; border: 1px solid #ef4444; color: #f87171; padding: 6px 12px; border-radius: 8px; cursor: pointer; font-size: 13px; }
    </style>
</head>
<body>
    <div class="container">
        <span class="badge">VigiaWeb Cloud · Revisión automática cada 5 min</span>
        <h1>Alertas sin ruido: cualquier web del mundo</h1>
        <p class="sub">Vigila precios, stock o novedades y recibe un aviso inmediato en tu móvil.</p>

        {% if mensaje %}
        <div class="{{ 'alert-err' if error else 'alert' }}">{{ mensaje }}</div>
        {% endif %}

        <div class="card">
            <form method="POST" action="/">
                <label>URL exacta a vigilar</label>
                <input type="url" name="url" placeholder="https://..." required>

                <label>Palabra clave o precio a vigilar (opcional)</label>
                <input type="text" name="palabra_clave" placeholder="Ej: En stock, Admitidos, 49,99 €">

                <label>Tu canal de aviso (Tema de ntfy)</label>
                <input type="text" name="tema" placeholder="ej. alerta_gabriel_9823" required>

                <button type="submit" class="btn-primary">Activar Vigilancia</button>
            </form>
        </div>

        <div class="card">
            <h3 style="margin-top:0;">Enlaces vigilados ({{ vigilancias|length }})</h3>
            {% if not vigilancias %}
                <p style="color:#94a3b8; font-size:14px;">Aún no tienes enlaces guardados.</p>
            {% endif %}
            {% for v in vigilancias %}
            <div class="item">
                <div>
                    <strong>{{ v[1] }}</strong><br>
                    <small style="color:#94a3b8;">Canal: {{ v[2] }}</small>
                    {% if v[3] %}
                        <span class="tag">Filtro: "{{ v[3] }}" ({{ 'Detectada' if v[5] else 'No aparece aún' }})</span>
                    {% else %}
                        <span class="tag">Modo: Web completa</span>
                    {% endif %}
                </div>
                <form method="POST" action="/borrar/{{ v[0] }}" style="margin:0;">
                    <button type="submit" class="btn-del">Borrar</button>
                </form>
            </div>
            {% endfor %}
        </div>
    </div>
</body>
</html>
"""

@app.route("/", methods=["GET", "POST"])
def index():
    mensaje = None
    error = False
    if request.method == "POST":
        url = request.form.get("url").strip()
        tema = request.form.get("tema").strip()
        palabra = request.form.get("palabra_clave", "").strip()
        try:
            huella, presente = analizar_web(url, palabra)
            conn = sqlite3.connect(DB_PATH)
            c = conn.cursor()
            c.execute(
                "INSERT INTO vigilancias (url, tema, palabra_clave, huella, palabra_presente) VALUES (?, ?, ?, ?, ?)",
                (url, tema, palabra, huella, presente)
            )
            conn.commit()
            conn.close()

            estado_texto = f" (Filtro '{palabra}': {'SÍ aparece' if presente else 'aún NO aparece'})" if palabra else ""
            enviar_notificacion(tema, "VigiaWeb Activado", f"Vigilando: {url}{estado_texto}")
            mensaje = f"¡Activado! Se revisará automáticamente cada 5 minutos.{estado_texto}"
        except Exception as e:
            error = True
            mensaje = f"No se pudo leer esa web: {e}"

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, url, tema, palabra_clave, huella, palabra_presente FROM vigilancias ORDER BY id DESC")
    vigilancias = c.fetchall()
    conn.close()

    return render_template_string(HTML_PAGINA, vigilancias=vigilancias, mensaje=mensaje, error=error)

@app.route("/borrar/<int:item_id>", methods=["POST"])
def borrar(item_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("DELETE FROM vigilancias WHERE id = ?", (item_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("index"))

@app.route("/ping")
def ping():
    return "OK", 200

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=10000)
