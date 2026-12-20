# -*- coding: utf-8 -*-
"""
本地浏览器插件通信桥（仅监听 127.0.0.1 本机回环地址，绝不对外网开放）。

安全机制：
  1. 仅绑定 127.0.0.1:47831，局域网/外网无法连接。
  2. 强制校验浏览器不可伪造的 Origin 头，只允许固定公钥对应的插件 ID 访问，普通网页一律拒绝。
  3. 强制校验 256 位随机配对码（X-PM-Token，常量时间比对）。
  4. 域名匹配严格按主域名（Registrable Domain）核对，防止钓鱼子域名套取密码。
"""
import hmac
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import importer

BRIDGE_HOST = "127.0.0.1"
BRIDGE_PORT = 47831
EXTENSION_ID = "kkijcgefhlgajoniaoaanicocmdplede"
ALLOWED_ORIGIN = f"chrome-extension://{EXTENSION_ID}"


def clean_web_url(url):
    """仅保留安全的 http/https 网址（去掉锚点与多余参数用于存储登录页）"""
    s = (url or "").strip()
    if not s:
        return ""
    p = urlparse(s)
    if p.scheme.lower() not in ("http", "https") or not p.hostname:
        return ""
    base = f"{p.scheme.lower()}://{p.netloc}{p.path or '/'}"
    return base[:300]


def registrable_domain(url):
    """提取可注册主域名，如 https://accounts.google.com/signin -> google.com"""
    s = (url or "").strip()
    if not s:
        return ""
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", s) and not re.match(r"^https?://", s, re.I):
        return ""
    p = urlparse(s if "://" in s else "https://" + s)
    if p.scheme.lower() not in ("http", "https"):
        return ""
    host = (p.hostname or "").lower().strip(".")
    if not host:
        return ""
    if host == "localhost" or re.match(r"^\d+(\.\d+){3}$", host):
        return f"{host}:{p.port}" if p.port else host
    parts = [x for x in host.split(".") if x]
    if len(parts) >= 3 and (parts[-2], parts[-1]) in importer._TWO_PART_TLDS:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def match_entries_for_url(entries, tab_url):
    """查找与当前网页严格同主域名的密码记录"""
    reg = registrable_domain(tab_url)
    if not reg:
        return []
    site_low = importer.name_from_url(tab_url).lower()
    matched = []
    for e in entries:
        e_url = (e.get("url") or "").strip()
        if e_url:
            if registrable_domain(e_url) == reg:
                matched.append(e)
        elif site_low and e.get("name", "").strip().lower() == site_low:
            matched.append(e)
    matched.sort(key=lambda x: (not x.get("favorite"), -x.get("updated", 0)))
    return matched


def _public_item(e):
    return {
        "id": e["id"],
        "name": e["name"],
        "username": e.get("username", ""),
        "password": e.get("password", ""),
        "url": e.get("url", ""),
        "category": e.get("category", ""),
        "favorite": bool(e.get("favorite")),
    }


class LocalBridgeServer:
    """在后台线程运行 127.0.0.1 HTTP 服务，所有对 Vault/UI 的读写都切回 Tkinter 主线程执行"""

    def __init__(self, app):
        self.app = app
        self.httpd = None
        self.thread = None
        self.last_error = ""

    @property
    def running(self):
        return self.httpd is not None

    def start(self):
        if self.httpd is not None:
            return True
        bridge = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return  # 不输出控制台日志，保护隐私

            def _cors(self):
                self.send_header("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
                self.send_header("Access-Control-Allow-Headers", "Content-Type, X-PM-Token")
                self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
                self.send_header("Cache-Control", "no-store")

            def _json(self, code, payload):
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self._cors()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _check_origin(self):
                origin = (self.headers.get("Origin") or "").strip()
                return origin == ALLOWED_ORIGIN

            def do_OPTIONS(self):
                if not self._check_origin():
                    self.send_response(403)
                    self.end_headers()
                    return
                self.send_response(204)
                self._cors()
                self.end_headers()

            def do_POST(self):
                if not self._check_origin():
                    self._json(403, {"ok": False, "error": "forbidden_origin"})
                    return
                length = int(self.headers.get("Content-Length") or 0)
                if length > 65536:
                    self._json(413, {"ok": False, "error": "payload_too_large"})
                    return
                try:
                    body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                except ValueError:
                    self._json(400, {"ok": False, "error": "bad_json"})
                    return
                req_token = (self.headers.get("X-PM-Token") or "").strip()
                code, resp = bridge.dispatch_on_main_thread(self.path, req_token, body)
                self._json(code, resp)

        try:
            self.httpd = ThreadingHTTPServer((BRIDGE_HOST, BRIDGE_PORT), Handler)
            self.httpd.daemon_threads = True
            self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
            self.thread.start()
            self.last_error = ""
            return True
        except OSError as ex:
            self.httpd = None
            self.last_error = str(ex)
            return False

    def stop(self):
        if self.httpd is not None:
            srv = self.httpd
            self.httpd = None
            threading.Thread(target=srv.shutdown, daemon=True).start()

    def dispatch_on_main_thread(self, path, req_token, body):
        done = threading.Event()
        box = {}

        def run():
            try:
                box["res"] = self._handle(path, req_token, body)
            except Exception as ex:
                box["res"] = (500, {"ok": False, "error": str(ex)})
            finally:
                done.set()

        self.app.call_on_ui(run)
        if not done.wait(timeout=5.0):
            return 504, {"ok": False, "error": "timeout"}
        return box["res"]

    def _handle(self, path, req_token, body):
        app = self.app
        if not app.theme.settings.get("bridge_enabled", True):
            return 403, {"ok": False, "error": "disabled", "message": "桌面端已关闭浏览器插件连接"}
        expected = app.theme.settings.get("bridge_token", "")
        if not expected or not req_token or not hmac.compare_digest(req_token, expected):
            return 401, {"ok": False, "error": "bad_token", "message": "配对码无效，请在插件中重新粘贴配对码"}

        unlocked = bool(app.vault.key)
        if path == "/api/status":
            return 200, {
                "ok": True,
                "unlocked": unlocked,
                "count": len(app.vault.entries) if unlocked else 0,
            }

        if path == "/api/focus":
            app.bring_to_front()
            return 200, {"ok": True, "unlocked": unlocked}

        if path == "/api/check":
            url = clean_web_url(body.get("url"))
            username = (body.get("username") or "").strip()
            password = body.get("password") or ""
            if not url or not password:
                return 200, {"ok": True, "unlocked": unlocked, "action": "none"}
            site = importer.name_from_url(url) or "网站"
            if not unlocked:
                return 200, {"ok": True, "unlocked": False, "action": "save", "site": site}
            matches = match_entries_for_url(app.vault.entries, url)
            for e in matches:
                if e.get("username", "").strip().lower() == username.lower():
                    if e.get("password", "") == password:
                        return 200, {"ok": True, "unlocked": True, "action": "none", "site": e["name"]}
                    return 200, {"ok": True, "unlocked": True, "action": "update", "site": e["name"]}
            return 200, {"ok": True, "unlocked": True, "action": "save", "site": site}

        if path == "/api/query":
            if not unlocked:
                return 200, {"ok": True, "unlocked": False, "matches": [], "results": []}
            url = clean_web_url(body.get("url"))
            q = (body.get("q") or "").strip().lower()
            matches = [_public_item(e) for e in match_entries_for_url(app.vault.entries, url)] if url else []
            results = []
            if q:
                terms = q.split()
                for e in sorted(app.vault.entries, key=lambda x: (not x.get("favorite"), x["name"].lower())):
                    hay = " ".join([e["name"], e.get("username", ""), e.get("url", ""), e.get("category", "")]).lower()
                    if all(t in hay for t in terms):
                        results.append(_public_item(e))
                        if len(results) >= 30:
                            break
            return 200, {"ok": True, "unlocked": True, "matches": matches, "results": results}

        if path == "/api/save":
            url = clean_web_url(body.get("url"))
            username = (body.get("username") or "").strip()
            password = body.get("password") or ""
            custom_name = (body.get("name") or "").strip()
            if not url or not password:
                return 400, {"ok": False, "error": "missing_fields", "message": "网址或密码不能为空"}
            if not unlocked:
                app.bring_to_front()
                return 423, {
                    "ok": False,
                    "error": "locked",
                    "message": "密码库已锁定，已在桌面唤起解锁窗口，解锁后再点一次保存即可",
                }
            return 200, app.save_from_browser(url, username, password, custom_name)

        return 404, {"ok": False, "error": "not_found"}
