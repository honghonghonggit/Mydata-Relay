"""relay 1개와 기관 2개(sec-a 8444, pub-b 8445)를 평가용 스위치와 함께 띄우고 끄는 도구."""
import os
import socket
import subprocess
import time
from pathlib import Path

from .common import CERTS, ROOT

RELAY_JAR = "relay/target/relay-0.1.0-SNAPSHOT.jar"
PROV_JAR = "provider-mock/target/provider-mock-0.1.0-SNAPSHOT.jar"


def port_free(p):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", p)) != 0


def wait_port(p, timeout=60):
    t = time.time()
    while time.time() - t < timeout:
        if not port_free(p):
            return True
        time.sleep(0.3)
    return False


class Stack:
    def __init__(self, name, work, relay_off="", prov_off="", relay_env=None):
        self.name, self.relay_off, self.prov_off = name, relay_off, prov_off
        self.relay_env = relay_env or {}
        self.dir = Path(work) / f"stack-{name}"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.anchor_dir = self.dir
        # 이전 실행의 앵커가 새 DB와 어긋나 검증이 실패하지 않도록 비운다(앵커는 DB와 한 쌍이다).
        (self.dir / "anchors.jsonl").unlink(missing_ok=True)
        self.procs = {}
        self.logs = []

    def _spawn(self, key, cwd, jar, extra):
        log = open(self.dir / f"{key}.log", "w")
        self.logs.append(log)
        env = {**os.environ, "CERT_DIR": str(CERTS), **extra}
        self.procs[key] = subprocess.Popen(["java", "-jar", str(ROOT / jar)], cwd=ROOT / cwd, env=env,
                                           stdout=log, stderr=subprocess.STDOUT)

    def start_relay(self):
        self._spawn("relay", "relay", RELAY_JAR, {
            "RELAY_DISABLED_DEFENSES": self.relay_off, "RELAY_EVAL_HOOKS": "true",
            "ANCHOR_DIR": str(self.anchor_dir), "ANCHOR_INTERVAL": "3600", **self.relay_env})

    def start_provider(self, pid):
        port = 8444 if pid == "sec-a" else 8445
        self._spawn(pid, "provider-mock", PROV_JAR, {
            "PROVIDER_ID": pid, "PROVIDER_PORT": str(port), "PROVIDER_DISABLED_DEFENSES": self.prov_off})

    def start(self):
        self.start_relay()
        self.start_provider("sec-a")
        self.start_provider("pub-b")
        for port in (8443, 8444, 8445):
            if not wait_port(port):
                raise RuntimeError(f"포트 {port}가 열리지 않음. 로그: {self.dir}")
        time.sleep(1.5)

    def reset(self, db_url):
        """데이터와 앵커를 함께 비운다. relay는 시작할 때 이전 실행의 기록을 앵커로 찍을 수 있어서 시작 뒤에 비운다."""
        import psycopg
        with psycopg.connect(db_url, autocommit=True) as c:
            c.execute("TRUNCATE audit_anchor, audit_event, issued_token, transfer_request, delegation_item, delegation, "
                      "agent_agreement, agent, subject_key, subject CASCADE")
        (self.dir / "anchors.jsonl").unlink(missing_ok=True)

    def kill(self, key):
        p = self.procs.pop(key, None)
        if p:
            p.terminate()
            try:
                p.wait(timeout=15)
            except subprocess.TimeoutExpired:
                p.kill()

    def stop(self):
        for k in list(self.procs):
            self.kill(k)
        for lg in self.logs:
            lg.close()
