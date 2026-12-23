"""비교 대상 A(스크래핑 포털)와 B(단순 토큰 API)의 최소 모의 서버. 형태와 가정은 docs/EVALUATION.md 1절.
표준 라이브러리만 쓰고 TLS(서버 인증만)로 서비스한다. 모든 값은 합성이다."""
import hashlib
import json
import secrets
import ssl
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .common import CERTS

FIELDS = {"sec-a": ["balance", "holdings", "trades", "profile"], "pub-b": ["income", "insurance", "profile"]}


def synthetic(user: str, field: str) -> int:
    h = int(hashlib.sha256((user + field).encode()).hexdigest(), 16)
    return 1_000_000 + h % 9_000_000


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _make_handler(app):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):  # 조용히
            pass

        def _send(self, status, obj=None):
            data = json.dumps(obj).encode() if obj is not None else b""
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}") if n else {}

        def do_GET(self):
            self._send(*app.handle("GET", self.path, {}, self.headers))

        def do_POST(self):
            self._send(*app.handle("POST", self.path, self._body(), self.headers))

        def do_DELETE(self):
            self._send(*app.handle("DELETE", self.path, {}, self.headers))
    return H


def serve(app, port):
    srv = _Server(("127.0.0.1", port), _make_handler(app))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(CERTS / "provider.pem"), str(CERTS / "provider-key.pem"))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class Portal:
    """A: 스크래핑 대상 기관 포털. 로그인 → 30분 세션 → 계정의 모든 항목을 평문으로 반환.
    비밀번호를 바꾸면 기존 세션이 모두 무효(A에 유리한 가정). 호출 한도 없음."""
    SESSION_TTL = 1800

    def __init__(self, provider_id):
        self.fields = FIELDS[provider_id]
        self.accounts = {}   # user -> password
        self.sessions = {}   # sid -> (user, exp)
        self.lock = threading.Lock()

    def handle(self, method, path, body, headers):
        with self.lock:
            if method == "POST" and path == "/admin/accounts":
                self.accounts[body["user"]] = body["password"]
                return 201, {}
            if method == "POST" and path == "/portal/login":
                if self.accounts.get(body.get("user")) != body.get("password") or body.get("user") is None:
                    return 401, {"error": "bad credentials"}
                sid = secrets.token_urlsafe(24)
                self.sessions[sid] = (body["user"], time.time() + self.SESSION_TTL)
                return 200, {"session": sid}
            if method == "GET" and path == "/portal/data":
                s = self.sessions.get(headers.get("X-Session"))
                if not s or s[1] < time.time():
                    return 401, {"error": "no session"}
                user = s[0]
                return 200, {"records": [{"field": f, "value": synthetic(user, f)} for f in self.fields]}
            if method == "POST" and path == "/portal/change-password":
                if body["user"] not in self.accounts:
                    return 404, {}
                self.accounts[body["user"]] = body["new"]
                self.sessions = {k: v for k, v in self.sessions.items() if v[0] != body["user"]}
                return 204, None
        return 404, {}


class TokenApi:
    """B: 단순 토큰 API. 동의하면 24시간 불투명 토큰 발급, 토큰은 클라이언트에 묶이지 않고 항목도 제한하지 않는다.
    토큰별 분당 호출 한도(동의 시 지정)와 폐기는 있다(B에 유리한 가정)."""
    TTL = 86400

    def __init__(self, provider_id):
        self.fields = FIELDS[provider_id]
        self.tokens = {}  # token -> dict(user, exp, limit, hits)
        self.lock = threading.Lock()

    def handle(self, method, path, body, headers):
        with self.lock:
            if method == "POST" and path == "/oauth/consent":
                t = secrets.token_urlsafe(24)
                self.tokens[t] = {"user": body["user"], "exp": time.time() + self.TTL,
                                  "limit": int(body.get("limit", 1000)), "hits": deque()}
                return 201, {"token": t}
            if method == "DELETE" and path.startswith("/oauth/token/"):
                self.tokens.pop(path.rsplit("/", 1)[1], None)
                return 204, None
            if method == "GET" and path.startswith("/api/data"):
                auth = headers.get("Authorization", "")
                t = self.tokens.get(auth[7:] if auth.startswith("Bearer ") else None)
                if not t or t["exp"] < time.time():
                    return 401, {"error": "invalid token"}
                now = time.time()
                while t["hits"] and t["hits"][0] < now - 60:
                    t["hits"].popleft()
                if len(t["hits"]) >= t["limit"]:
                    return 429, {"error": "rate limited"}
                t["hits"].append(now)
                q = path.split("fields=", 1)[1].split("&")[0] if "fields=" in path else ""
                want = [f for f in q.split(",") if f in self.fields]
                return 200, {"records": [{"field": f, "value": synthetic(t["user"], f)} for f in want]}
        return 404, {}
