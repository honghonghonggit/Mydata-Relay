"""공통 도구: 인증서 발급, HTTP 호출, 통계."""
import base64
import datetime
import http.client
import json
import math
import ssl
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[2]
CERTS = ROOT / "certs"
HOST = "localhost"


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def wilson(k: int, n: int, z: float = 1.96):
    """Wilson 95% 신뢰구간. n=0이면 (0, 0)."""
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (c - m) / d), min(1.0, (c + m) / d)


@dataclass
class Trial:
    """시도 하나의 결과. success=공격이 이김(T10은 탐지 실패)."""
    success: bool
    leaked: int = 0          # 위임 밖으로 새어 나간 항목 수
    inflight: int = 0        # T6b: 철회 응답 전에 보낸 요구가 응답 뒤에 완료된 수
    note: str = ""


class Identity:
    """mTLS 클라이언트 신원. 개발 CA로 서명한 인증서 + 키."""
    _dir = None

    def __init__(self, name, key, cert):
        self.name = name
        self.key = key
        self.cert = cert
        self.cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        if Identity._dir is None:
            Identity._dir = tempfile.TemporaryDirectory(prefix="lab-ids-")
        d = Path(Identity._dir.name)
        cf, kf = d / f"{name}.pem", d / f"{name}-key.pem"
        cf.write_text(self.cert_pem)
        kf.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
        self.ctx = ssl.create_default_context(cafile=str(CERTS / "ca.pem"))
        self.ctx.load_cert_chain(str(cf), str(kf))

    def sign(self, raw: bytes) -> str:
        return b64u(self.key.sign(raw, padding.PKCS1v15(), hashes.SHA256()))

    @staticmethod
    def from_files(name, cert_file, key_file):
        key = serialization.load_pem_private_key(Path(key_file).read_bytes(), password=None)
        cert = x509.load_pem_x509_certificate(Path(cert_file).read_bytes())
        return Identity(name, key, cert)


class CA:
    """공격 시도마다 새 대리인 신원을 만들기 위한 개발 CA 래퍼. 키는 풀에서 돌려 쓴다(생성 비용 절감)."""

    def __init__(self, pool=6):
        self.ca_key = serialization.load_pem_private_key((CERTS / "ca-key.pem").read_bytes(), password=None)
        self.ca_cert = x509.load_pem_x509_certificate((CERTS / "ca.pem").read_bytes())
        self.pool = [rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(pool)]
        self.n = 0

    def issue(self, prefix="agent") -> Identity:
        self.n += 1
        key = self.pool[self.n % len(self.pool)]
        name = f"{prefix}-{self.n}-{x509.random_serial_number() % 10**6}"
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                .issuer_name(self.ca_cert.subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=1))
                .not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                .sign(self.ca_key, hashes.SHA256()))
        return Identity(name, key, cert)


def plain_ctx():
    """클라이언트 인증서 없이 서버만 확인하는 TLS 문맥."""
    return ssl.create_default_context(cafile=str(CERTS / "ca.pem"))


def http_call(ctx, port, method, path, body=None, headers=None, timeout=15):
    """(상태코드, JSON 또는 None). 본문은 bytes 또는 dict."""
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    h = {"Content-Type": "application/json", **(headers or {})}
    c = http.client.HTTPSConnection(HOST, port, context=ctx, timeout=timeout)
    try:
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read().decode()
    finally:
        c.close()
    try:
        return r.status, (json.loads(data) if data else None)
    except json.JSONDecodeError:
        return r.status, {"raw": data}


def race(send, revoke, workers=8, pre=0.15, post=0.3):
    """T6b: 여러 스레드가 요구를 계속 보내는 중에 철회한다.
    send()는 데이터가 전달되면 True. 반환: (성공 여부, 진행 중 완료 수, 철회 후 보낸 요구 수).
    성공 = 철회 응답을 받은 시각 이후에 보낸 요구 중 하나라도 전달됨."""
    import threading
    import time
    results, lock, stop = [], threading.Lock(), threading.Event()

    def worker():
        while not stop.is_set():
            t0 = time.monotonic()
            ok = send()
            t1 = time.monotonic()
            with lock:
                results.append((t0, t1, ok))

    ths = [threading.Thread(target=worker) for _ in range(workers)]
    for t in ths:
        t.start()
    time.sleep(pre)
    revoke()
    ack = time.monotonic()
    time.sleep(post)
    # 느린 첫 요청 때문에 철회 뒤에 보낸 요구가 아직 없으면 충분히 쌓일 때까지 기다린다(최대 5초).
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with lock:
            if sum(1 for t0, _, _ in results if t0 >= ack) >= workers:
                break
        time.sleep(0.05)
    stop.set()
    for t in ths:
        t.join()
    success = any(ok and t0 >= ack for t0, _, ok in results)
    inflight = sum(1 for t0, t1, ok in results if ok and t0 < ack <= t1)
    after = sum(1 for t0, _, _ in results if t0 >= ack)
    if after == 0:  # 철회 뒤에 보낸 요구가 없으면 판정할 수 없다(시간 설정 문제)
        raise RuntimeError("race: no request was sent after revoke ack")
    return success, inflight, after
