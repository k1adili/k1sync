import hmac
import ipaddress
import io
import os
import secrets
import socket
import sys
import threading
import webbrowser
from pathlib import Path

import qrcode
from flask import (
    Blueprint,
    Flask,
    abort,
    jsonify,
    make_response,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.serving import make_server


def _resource_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS"))
    return Path(__file__).resolve().parent


def _app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 80))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def _is_local_address(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if ip.version == 4:
        return (
            ip.is_loopback
            or ip.is_link_local
            or ip in ipaddress.ip_network("10.0.0.0/8")
            or ip in ipaddress.ip_network("172.16.0.0/12")
            or ip in ipaddress.ip_network("192.168.0.0/16")
        )
    return (
        ip.is_loopback
        or ip.is_link_local
        or ip in ipaddress.ip_network("fc00::/7")
    )


def _available_name(directory: Path, original_name: str) -> Path:
    safe_name = original_name.replace("\\", "/").rsplit("/", 1)[-1]
    safe_name = "".join(
        char
        for char in safe_name
        if char.isprintable() and char not in '<>:"/\\|?*'
    ).strip(" .")
    if not safe_name or safe_name in (".", ".."):
        safe_name = "upload"
    reserved_names = {
        "CON",
        "PRN",
        "AUX",
        "NUL",
    }
    reserved_names.update("COM{}".format(number) for number in range(1, 10))
    reserved_names.update("LPT{}".format(number) for number in range(1, 10))
    if safe_name.split(".", 1)[0].upper() in reserved_names:
        safe_name = "_" + safe_name
    candidate = directory / safe_name
    stem, suffix = candidate.stem, candidate.suffix
    counter = 1
    while candidate.exists():
        candidate = directory / "{} ({}){}".format(stem, counter, suffix)
        counter += 1
    return candidate


def create_app(download_dir=None, access_pin=None, access_path=None):
    resources = _resource_dir()
    app = Flask(
        __name__,
        template_folder=str(resources / "templates"),
        static_folder=str(resources / "static"),
    )
    app.secret_key = secrets.token_hex(32)
    app.config["DOWNLOAD_DIR"] = Path(download_dir or (_app_dir() / "download"))
    app.config["ACCESS_PIN"] = (
        os.environ.get("K1_TRANSFER_PIN", "") if access_pin is None else access_pin
    )
    app.config["ACCESS_PATH"] = access_path or secrets.token_urlsafe(32)
    app.config["MAX_CONTENT_LENGTH"] = None
    app.config["MAX_FORM_PARTS"] = None
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Strict"
    app.config["DOWNLOAD_DIR"].mkdir(parents=True, exist_ok=True)

    transfer = Blueprint(
        "transfer", __name__, url_prefix="/{}".format(app.config["ACCESS_PATH"])
    )

    @app.before_request
    def restrict_to_local_network():
        if not _is_local_address(request.remote_addr or ""):
            abort(403)

        pin = app.config["ACCESS_PIN"]
        if (
            pin
            and request.endpoint
            not in ("transfer.index", "transfer.unlock", "transfer.qr_code", "static")
            and not session.get("authorized")
        ):
            abort(401)

    @app.after_request
    def prevent_path_token_referrers(response):
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @transfer.get("/")
    def index():
        return render_template(
            "index.html",
            pin_required=bool(app.config["ACCESS_PIN"]),
            local_url="http://{}:8585/{}".format(
                _local_ip(), app.config["ACCESS_PATH"]
            ),
            base_path=url_for("transfer.index").rstrip("/"),
        )

    @transfer.post("/api/unlock")
    def unlock():
        if not app.config["ACCESS_PIN"]:
            return jsonify({"ok": True})
        submitted_pin = request.get_json(silent=True) or {}
        pin = submitted_pin.get("pin", "")
        if not isinstance(pin, str) or not hmac.compare_digest(
            pin, app.config["ACCESS_PIN"]
        ):
            return jsonify({"error": "کد دسترسی نادرست است."}), 403
        session["authorized"] = True
        return jsonify({"ok": True})

    @transfer.get("/api/files")
    def list_files():
        files = []
        for item in app.config["DOWNLOAD_DIR"].iterdir():
            if item.is_file() and not item.is_symlink():
                files.append(
                    {
                        "name": item.name,
                        "size": item.stat().st_size,
                        "url": url_for("transfer.download_file", filename=item.name),
                    }
                )
        files.sort(key=lambda item: item["name"].casefold())
        return jsonify(files)

    @transfer.post("/api/upload")
    def upload_files():
        uploads = request.files.getlist("files")
        if not uploads or all(not item.filename for item in uploads):
            return jsonify({"error": "فایلی برای ارسال انتخاب نشده است."}), 400

        saved = []
        for upload in uploads:
            if not upload.filename:
                continue
            destination = _available_name(
                app.config["DOWNLOAD_DIR"], upload.filename
            )
            upload.save(destination)
            saved.append(destination.name)
        return jsonify({"saved": saved})

    @transfer.get("/download/<path:filename>")
    def download_file(filename):
        return send_from_directory(
            app.config["DOWNLOAD_DIR"], filename, as_attachment=True
        )

    @transfer.get("/qr.png")
    def qr_code():
        image = qrcode.make(
            "http://{}:8585/{}".format(_local_ip(), app.config["ACCESS_PATH"])
        )
        output = io.BytesIO()
        image.save(output, format="PNG")
        response = make_response(output.getvalue())
        response.headers["Content-Type"] = "image/png"
        response.headers["Cache-Control"] = "no-store"
        return response

    app.register_blueprint(transfer)
    return app


app = create_app()


def run_server():
    host = "0.0.0.0"
    port = 8585
    server = make_server(host, port, app, threaded=True)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    access_path = app.config["ACCESS_PATH"]
    browser_url = "http://127.0.0.1:{}/{}/".format(port, access_path)
    if not webbrowser.open(browser_url):
        print("Could not open a browser automatically. Visit {} instead.".format(browser_url))

    server_thread.join()


if __name__ == "__main__":
    address = _local_ip()
    print("K1 Sync: http://{}:8585/{}".format(address, app.config["ACCESS_PATH"]))
    if app.config["ACCESS_PIN"]:
        print("PIN access is enabled.")
    run_server()
