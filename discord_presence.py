#!/usr/bin/env python3
"""
Spotidy -> Discord Rich Presence companion.

Run this on the same Windows computer as the Discord desktop app.
The Spotidy website sends only the current track information to this
localhost-only helper. No Discord password or bot token is used.
"""
from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from pypresence import Presence
from pypresence.types import ActivityType, StatusDisplayType


HOST = "127.0.0.1"
PORT = 32145
SITE_URL = os.getenv("SPOTIDY_SITE_URL", "https://spotidy-api.onrender.com")
IMAGE_KEY = os.getenv("SPOTIDY_DISCORD_IMAGE_KEY", "").strip()
CONFIG_PATH = Path(__file__).with_name("discord_presence_config.json")

DEFAULT_ORIGINS = {
    "https://spotidy-api.onrender.com",
    "https://vanarkushin-netizen.github.io",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
    "http://localhost:5500",
    "http://127.0.0.1:5500",
}
configured_origins = {
    item.strip().rstrip("/")
    for item in os.getenv("SPOTIDY_ALLOWED_ORIGINS", "").split(",")
    if item.strip()
}
ALLOWED_ORIGINS = configured_origins or DEFAULT_ORIGINS

rpc_lock = threading.RLock()
rpc_client: Optional[Presence] = None
client_id = ""


def load_client_id() -> str:
    """Load the public Discord Application ID from env, local config, or prompt."""
    value = os.getenv("SPOTIDY_DISCORD_CLIENT_ID", "").strip()
    if not value and CONFIG_PATH.exists():
        try:
            saved = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            value = str(saved.get("client_id", "")).strip()
        except (OSError, ValueError, TypeError):
            value = ""

    while not value:
        print()
        print("Создай приложение Spotidy в Discord Developer Portal.")
        print("Скопируй Application ID из раздела General Information.")
        value = input("Вставь Discord Application ID: ").strip()

    if not value.isdigit() or not (17 <= len(value) <= 22):
        raise SystemExit("Некорректный Application ID. Нужен числовой ID из Discord Developer Portal.")

    try:
        CONFIG_PATH.write_text(
            json.dumps({"client_id": value}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except OSError as exc:
        print("Не удалось сохранить ID в конфиг:", exc)
    return value


def connect_rpc() -> Presence:
    """Connect or reconnect to the Discord desktop client's local RPC socket."""
    global rpc_client
    with rpc_lock:
        if rpc_client is None:
            candidate = Presence(client_id)
            candidate.connect()
            rpc_client = candidate
        return rpc_client


def clear_presence() -> None:
    global rpc_client
    with rpc_lock:
        if rpc_client is None:
            return
        try:
            rpc_client.clear()
        except Exception:
            rpc_client = None
            return


def update_presence(payload: dict) -> None:
    title = str(payload.get("title", "")).strip()[:128]
    artist = str(payload.get("artist", "")).strip()[:96]
    if len(title) < 2:
        raise ValueError("Название трека слишком короткое.")

    paused = bool(payload.get("paused", False))
    playing = bool(payload.get("playing", False))
    if not playing and not paused:
        clear_presence()
        return

    if paused:
        state = ("Пауза · " + artist) if artist else "Пауза"
        start_ms = None
    else:
        state = ("Исполнитель: " + artist) if artist else "Музыка в Spotidy"
        try:
            start_ms = int(payload.get("startedAt") or time.time() * 1000)
        except (TypeError, ValueError, OverflowError):
            start_ms = int(time.time() * 1000)
        now_ms = int(time.time() * 1000)
        if start_ms < now_ms - 7 * 24 * 60 * 60 * 1000 or start_ms > now_ms + 5000:
            start_ms = now_ms

    options = {
        "activity_type": ActivityType.LISTENING,
        "status_display_type": StatusDisplayType.DETAILS,
        "details": title,
        "state": state[:128],
        "buttons": [{"label": "Открыть Spotidy", "url": SITE_URL}],
    }
    if start_ms is not None:
        options["start"] = start_ms
    if IMAGE_KEY:
        options["large_image"] = IMAGE_KEY
        options["large_text"] = "Spotidy"

    global rpc_client
    with rpc_lock:
        try:
            active_client = connect_rpc()
            active_client.update(**options)
        except Exception:
            rpc_client = None
            raise


class PresenceHandler(BaseHTTPRequestHandler):
    server_version = "SpotidyPresence/1.0"

    def log_message(self, fmt: str, *args) -> None:
        print("[Spotidy Presence] " + (fmt % args))

    def send_json(self, status: int, data: dict) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def send_cors_headers(self) -> None:
        origin = (self.headers.get("Origin") or "").rstrip("/")
        if origin in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Max-Age", "600")
            self.send_header("Vary", "Origin")

    def origin_is_allowed(self) -> bool:
        origin = (self.headers.get("Origin") or "").rstrip("/")
        return origin in ALLOWED_ORIGINS

    def do_OPTIONS(self) -> None:
        if not self.origin_is_allowed():
            self.send_json(403, {"ok": False, "error": "Origin is not allowed"})
            return
        self.send_response(204)
        self.send_cors_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        if urlparse(self.path).path != "/health":
            self.send_json(404, {"ok": False, "error": "Not found"})
            return
        if not self.origin_is_allowed():
            self.send_json(403, {"ok": False, "error": "Origin is not allowed"})
            return

        connected = False
        error = ""
        try:
            connect_rpc()
            connected = True
        except Exception as exc:
            error = str(exc)[:180]
        self.send_json(200, {
            "ok": True,
            "service": "spotidy-discord-presence",
            "discord_connected": connected,
            "error": error,
        })

    def do_POST(self) -> None:
        if urlparse(self.path).path != "/presence":
            self.send_json(404, {"ok": False, "error": "Not found"})
            return
        if not self.origin_is_allowed():
            self.send_json(403, {"ok": False, "error": "Origin is not allowed"})
            return
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            self.send_json(415, {"ok": False, "error": "Expected application/json"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > 8192:
            self.send_json(413, {"ok": False, "error": "Invalid request size"})
            return

        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object")
            if payload.get("clear"):
                clear_presence()
            else:
                update_presence(payload)
            self.send_json(200, {"ok": True})
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            self.send_json(400, {"ok": False, "error": str(exc)[:180]})
        except Exception as exc:
            self.send_json(503, {
                "ok": False,
                "error": "Discord Desktop не подключён. Открой Discord и попробуй снова.",
                "details": str(exc)[:180],
            })


def main() -> None:
    global client_id
    client_id = load_client_id()

    print()
    print("Spotidy Discord Presence")
    print("Discord должен быть открыт в настольном приложении.")
    try:
        connect_rpc()
        print("Discord: подключён.")
    except Exception as exc:
        print("Discord пока не подключён:", str(exc)[:160])
        print("Помощник продолжит работать и попробует подключиться при следующем обновлении.")

    server = ThreadingHTTPServer((HOST, PORT), PresenceHandler)
    server.daemon_threads = True
    print("Локальный помощник запущен: http://127.0.0.1:" + str(PORT))
    print("Разрешённые сайты:", ", ".join(sorted(ALLOWED_ORIGINS)))
    print("Чтобы остановить помощник, нажми Ctrl+C.")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\nЗавершение...")
    finally:
        server.shutdown()
        server.server_close()
        clear_presence()
        with rpc_lock:
            if rpc_client is not None:
                try:
                    rpc_client.close()
                except Exception:
                    pass
        print("Discord Presence остановлен.")


if __name__ == "__main__":
    main()
