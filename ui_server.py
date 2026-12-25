#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Pashamin
"""Локальный сервер интерфейса CEP-2.

Отдаёт `ui/` (3D-визуализация) и небольшой JSON API:
  GET  /api/health   -> {"ok": true, "protocol": "CEP-2"}
  POST /api/encrypt  -> {"token", "encKey", "nonce"}  (scrypt на Python, быстро)
  POST /api/decrypt  -> {"text", "encKey", "nonce"}

Запуск:
  python ui_server.py
  python ui_server.py --port 9000 --no-browser

Если открыть `ui/index.html` напрямую как файл (file://), интерфейс
работает полностью автономно через JS-реализацию (чуть медленнее из-за scrypt).
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import secrets
import struct
import sys
import threading
import traceback
import webbrowser
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import cep2  # noqa: E402

UI_DIR = ROOT / "ui"
MAX_BODY = 2 * 1024 * 1024  # 2 МБ — с запасом для текста и токена


def _encrypt(text: str, password: str) -> dict:
    salt = secrets.token_bytes(cep2.SALT_SIZE)
    nonce = secrets.token_bytes(cep2.NONCE_SIZE)
    enc_key, mac_key = cep2.derive_keys(password, salt)
    ciphertext = cep2._xor_keystream(text.encode("utf-8"), enc_key, nonce)
    header = cep2.MAGIC + salt + nonce + struct.pack("<I", len(ciphertext))
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    encoded = base64.urlsafe_b64encode(header + ciphertext + tag).decode("ascii").rstrip("=")
    return {
        "token": cep2.TOKEN_PREFIX + encoded,
        "encKey": enc_key.hex(),
        "nonce": nonce.hex(),
    }


def _decrypt(token: str, password: str) -> dict:
    if not token.startswith(cep2.TOKEN_PREFIX):
        raise ValueError("токен не начинается с CEP2:")
    body = token[len(cep2.TOKEN_PREFIX):]
    try:
        blob = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("некорректная base64-кодировка токена") from exc
    if len(blob) < cep2.HEADER_SIZE + cep2.TAG_SIZE:
        raise ValueError("токен слишком короткий")

    salt = blob[4:4 + cep2.SALT_SIZE]
    nonce = blob[4 + cep2.SALT_SIZE:4 + cep2.SALT_SIZE + cep2.NONCE_SIZE]
    plain = cep2.decrypt_bytes(token, password)
    try:
        text = plain.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("расшифрованные данные не являются корректным UTF-8") from exc
    enc_key, _ = cep2.derive_keys(password, salt)
    return {"text": text, "encKey": enc_key.hex(), "nonce": nonce.hex()}


class Handler(SimpleHTTPRequestHandler):
    server_version = "CEP2UI/1.0"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(UI_DIR), **kwargs)

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        # Логируем только API-запросы, чтобы не засорять консоль ассетами.
        if args and "/api/" in str(args[0]):
            super().log_message(fmt, *args)

    def _send_json(self, status: int, payload: dict) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/api/health":
            self._send_json(200, {"ok": True, "protocol": "CEP-2", "name": "Crystal Encryption Protocol"})
            return
        if path == "/api/encrypt" or path == "/api/decrypt":
            self._send_json(405, {"ok": False, "error": "используйте POST"})
            return
        super().do_GET()

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path not in ("/api/encrypt", "/api/decrypt"):
            self._send_json(404, {"ok": False, "error": "неизвестный метод API"})
            return

        try:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise ValueError("некорректный Content-Length") from exc
            if length <= 0:
                raise ValueError("пустое тело запроса")
            if length > MAX_BODY:
                raise ValueError("слишком большой запрос")

            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("тело запроса не является корректным JSON") from exc
            if not isinstance(payload, dict):
                raise ValueError("ожидался JSON-объект")

            password = payload.get("password")
            if not isinstance(password, str) or not password:
                raise ValueError("пустой пароль")

            if path == "/api/encrypt":
                text = payload.get("text")
                if not isinstance(text, str):
                    raise ValueError("поле text должно быть строкой")
                if len(text.encode("utf-8")) > 512 * 1024:
                    raise ValueError("слишком длинный текст (максимум 512 КБ UTF-8)")
                result = _encrypt(text, password)
            else:
                token = payload.get("token")
                if not isinstance(token, str) or not token:
                    raise ValueError("пустой токен")
                result = _decrypt(token.strip(), password)

            result["ok"] = True
            self._send_json(200, result)
        except ValueError as exc:
            self._send_json(400, {"ok": False, "error": str(exc)})
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            self._send_json(500, {"ok": False, "error": "внутренняя ошибка сервера"})


def make_server(host: str, port: int) -> ThreadingHTTPServer:
    ThreadingHTTPServer.allow_reuse_address = True
    return ThreadingHTTPServer((host, port), Handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CEP-2: локальный сервер 3D-интерфейса")
    parser.add_argument("--host", default="127.0.0.1", help="адрес (по умолчанию 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="начальный порт (по умолчанию 8000)")
    parser.add_argument("--no-browser", action="store_true", help="не открывать браузер автоматически")
    args = parser.parse_args(argv)

    server = None
    port = args.port
    for candidate in range(args.port, args.port + 20):
        try:
            server = make_server(args.host, candidate)
            port = candidate
            break
        except OSError:
            continue

    if server is None:
        print(f"Не удалось занять порт в диапазоне {args.port}..{args.port + 19}", file=sys.stderr)
        return 1

    shown_host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    url = f"http://{shown_host}:{port}/"
    print("=" * 62)
    print("  CEP-2 — интерактивный кристалл / Crystal Encryption Protocol")
    print("=" * 62)
    print(f"  Интерфейс:  {url}")
    print(f"  API:        {url}api/health")
    print("  Учебный шифр — не для реальных секретов.")
    print("  Остановить: Ctrl+C")
    print("=" * 62)

    if not args.no_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановлено.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
