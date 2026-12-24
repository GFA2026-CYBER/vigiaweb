# VigiaWeb

Monitor de alertas web desarrollado con **Flask** que vigila páginas públicas en busca de palabras clave y envía avisos automáticos por correo electrónico en cuanto aparecen.

## Características principales

* **Alertas en segundo plano:** Motor en hilo dedicado que revisa las URLs activas cada 60 segundos y mueve las completadas automáticamente al historial.
* **Actualización en tiempo real:** La portada (`/`) consulta `/api/tareas` cada 15 segundos mediante `fetch` para refrescar la tabla sin recargar la página.
* **Escáner rápido en vivo (`/comprobar`):** Permite probar si una web es accesible y si una palabra clave ya aparece antes de crear una alerta, mostrando un extracto del contexto.
* **Historial de alertas (`/historial`):** Separa las alertas activas de las ya detectadas o finalizadas.
* **Panel de estado real (`/estado`):** Semáforo dinámico (verde / amarillo / rojo) basado en la conectividad de la base de datos, el tiempo desde el último escaneo, la configuración de Brevo API y la capacidad global.
* **Guía de uso y seguridad (`/guia`):** Documentación integrada para los usuarios sobre compatibilidad y protecciones activas.
* **Herencia de plantillas:** Interfaz centralizada con Jinja2 (`templates/base.html`) para mantener la navegación y los estilos unificados.

## Seguridad y fiabilidad

* **Protección Anti-SSRF:** Valida esquema (`http`/`https`), longitud y resuelve la IP real del dominio (incluyendo hasta 3 saltos de redirección) para bloquear IPs privadas, *loopback*, reservadas o de enlace local.
* **Aislamiento por sesión:** Cada alerta se asocia a un token aleatorio único guardado en la sesión del navegador.
* **Rate Limiting:** Límite de 5 alertas válidas por hora por IP y un tope global de alertas activas.
* **Escape de salida:** Sanitización de contenido tanto en los correos HTML como en el renderizado dinámico en JavaScript.

## Stack tecnológico

* **Backend:** Python, Flask
* **Base de datos:** PostgreSQL (producción en Render) / SQLite (desarrollo local)
* **Scraping:** Requests + BeautifulSoup4
* **Notificaciones:** Brevo API
* **Frontend:** HTML, CSS, JavaScript nativo, Jinja2

## Estructura del proyecto

```text
├── app.py
├── requirements.txt
├── static/
│   └── favicon.png
└── templates/
    ├── base.html
    ├── index.html
    ├── comprobar.html
    ├── historial.html
    ├── estado.html
    └── guia.html
```

## Variables de entorno

Para desplegarlo en producción (por ejemplo, en Render), configura las siguientes variables:

| Variable | Descripción |
| --- | --- |
| `SECRET_KEY` | Clave secreta para firmar las sesiones de Flask. |
| `DATABASE_URL` | Cadena de conexión a PostgreSQL (si no está definida, usa SQLite local `vigilante.db`). |
| `BREVO_API_KEY` | Clave API de Brevo para el envío de correos transaccionales. |
| `SENDER_EMAIL` | Dirección de correo remitente verificada en Brevo. |

## Ejecución en local

1. Instala las dependencias:
   ```bash
   pip install -r requirements.txt
   ```
2. Inicia la aplicación:
   ```bash
   python app.py
   ```
3. Abre `http://localhost:5000` en tu navegador.
