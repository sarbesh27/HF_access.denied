"""VYRO Flask application factory using pure server-side page & form routing.

No Jinja2 templates, no SQLite, no TensorFlow/Keras, and no REST API endpoints.
"""

from __future__ import annotations

import logging
import mimetypes
import secrets
import sys
from pathlib import Path

from flask import Flask, Response, send_from_directory, session

# Fix Windows registry MIME-type issues where .js is served as text/plain
mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("text/css", ".css")
mimetypes.add_type("image/svg+xml", ".svg")

# Ensure project root is importable when running `python backend/app.py` directly
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.config import Config
from backend.models.model_loader import load_model_bundle
from backend.routes.web import web_bp
from backend.services.history_service import HistoryService
from backend.views.html_views import render_status_html


def create_app(config_obj: type[Config] = Config) -> Flask:
    public_dir = (PROJECT_ROOT / "public").resolve()
    css_dir = (public_dir / "css").resolve()
    js_dir = (public_dir / "js").resolve()

    app = Flask(__name__, static_folder=None)
    app.config.from_object(config_obj)
    app.config["SECRET_KEY"] = config_obj.SECRET_KEY or secrets.token_hex(32)
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    logging.basicConfig(
        level=getattr(logging, config_obj.LOG_LEVEL, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger = logging.getLogger("vyro")

    app.config["HISTORY_SERVICE"] = HistoryService(config_obj.HISTORY_FILE_PATH)
    app.config["MODEL_BUNDLE"] = load_model_bundle(config_obj.MODEL_DIR)
    app.config["LAST_BATCH_RESULTS"] = None
    app.config["LAST_BATCH_SUMMARY"] = None

    bundle = app.config["MODEL_BUNDLE"]
    if bundle.loaded:
        logger.info("VYRO backend ready with trained NumPy LSTM model (pure HTML routing mode).")
    else:
        logger.warning("VYRO backend started WITHOUT trained model artifacts: %s", bundle.error)

    # Explicit CSS/JS routes guarantee exact Content-Type headers on Windows/Linux/macOS
    @app.get("/css/<path:filename>")
    @app.get("/public/css/<path:filename>")
    def serve_css(filename: str):
        return send_from_directory(css_dir, filename, mimetype="text/css")

    @app.get("/js/<path:filename>")
    @app.get("/public/js/<path:filename>")
    def serve_js(filename: str):
        return send_from_directory(js_dir, filename, mimetype="application/javascript")

    @app.get("/favicon.ico")
    def serve_favicon():
        return Response(status=204)

    @app.before_request
    def ensure_csrf_token() -> None:
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(32)

    app.register_blueprint(web_bp)

    @app.errorhandler(404)
    def handle_404(_err):
        page_html = render_status_html(
            page_title="Page Not Found",
            threshold=config_obj.DEFAULT_ANOMALY_THRESHOLD,
            store_ok=False,
            bundle=app.config["MODEL_BUNDLE"].status_dict(),
            chart_payload={"page": "status"},
        )
        return Response(page_html, status=404, mimetype="text/html; charset=utf-8")

    @app.errorhandler(413)
    def handle_413(_err):
        return (
            f"Uploaded file exceeds maximum allowed size ({config_obj.MAX_UPLOAD_MB} MB).",
            413,
        )

    @app.errorhandler(500)
    def handle_500(err):
        logger.exception("Unhandled Flask error: %s", err)
        return ("Internal server error.", 500)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(
        host=Config.HOST,
        port=Config.PORT,
        debug=Config.DEBUG,
    )
