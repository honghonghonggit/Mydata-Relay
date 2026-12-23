"""가상 대리인. 인증서로 mTLS 접속하고 요구 본문에 서명해 relay에 전송요구를 보낸다.

사용 예 (프로젝트 루트에서):
  python agent-mock/agent.py register --subject-name x --agreements sec-a:balance:5,sec-a:holdings:5
  python agent-mock/agent.py request --delegation <id> --provider sec-a --fields balance
의존성: python -m pip install cryptography
"""
import argparse
import base64
import http.client
import json
import ssl
import sys
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

ROOT = Path(__file__).resolve().parent.parent
CERTS = ROOT / "certs"
HOST, PORT = "localhost", 8443


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def connect(client_cert: bool) -> http.client.HTTPSConnection:
    ctx = ssl.create_default_context(cafile=str(CERTS / "ca.pem"))
    if client_cert:
        ctx.load_cert_chain(str(CERTS / "agent.pem"), str(CERTS / "agent-key.pem"))
    return http.client.HTTPSConnection(HOST, PORT, context=ctx)


def call(method: str, path: str, body: bytes | None = None, headers: dict | None = None, client_cert=False):
    c = connect(client_cert)
    c.request(method, path, body=body, headers={"Content-Type": "application/json", **(headers or {})})
    r = c.getresponse()
    data = r.read().decode()
    return r.status, (json.loads(data) if data else None)


def sign(raw: bytes) -> str:
    key = serialization.load_pem_private_key((CERTS / "agent-key.pem").read_bytes(), password=None)
    return b64u(key.sign(raw, padding.PKCS1v15(), hashes.SHA256()))


def cmd_register(a):
    agreements = []
    for item in a.agreements.split(","):
        provider, field, limit = item.split(":")
        agreements.append({"providerId": provider, "field": field, "rateLimitPerMin": int(limit)})
    body = {"name": "agent-mock", "certPem": (CERTS / "agent.pem").read_text(), "agreements": agreements}
    status, out = call("POST", "/api/agents", json.dumps(body).encode())
    print(json.dumps({"status": status, **out}))
    return 0 if status == 201 else 1


def cmd_request(a):
    body = {
        "delegationId": a.delegation,
        "providerId": a.provider,
        "fields": a.fields.split(","),
        "nonce": a.nonce or uuid.uuid4().hex,
        "idempotencyKey": a.idempotency_key or uuid.uuid4().hex,
    }
    raw = json.dumps(body).encode()
    headers = {} if a.no_signature else {"X-Body-Signature": sign(raw)}
    status, out = call("POST", "/relay/v1/transfer-requests", raw, headers, client_cert=not a.no_cert)
    print(json.dumps({"httpStatus": status, "body": out}, ensure_ascii=False))
    return 0 if status == 201 else 2


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("register")
    r.add_argument("--agreements", required=True, help="provider:field:limitPerMin,...")
    r.set_defaults(fn=cmd_register)
    q = sub.add_parser("request")
    q.add_argument("--delegation", required=True)
    q.add_argument("--provider", required=True)
    q.add_argument("--fields", required=True)
    q.add_argument("--nonce")
    q.add_argument("--idempotency-key")
    q.add_argument("--no-signature", action="store_true", help="서명 없이 보내기(거절 확인용)")
    q.add_argument("--no-cert", action="store_true", help="인증서 없이 접속(거절 확인용)")
    q.set_defaults(fn=cmd_request)
    a = p.parse_args()
    sys.exit(a.fn(a))


if __name__ == "__main__":
    main()
