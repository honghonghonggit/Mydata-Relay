"""relay 1개와 기관 2개를 평가용 스위치와 함께 띄우고 끄는 도구.

슬롯마다 포트와 DB가 따로라서 여러 대상을 동시에 돌려도 섞이지 않는다.
개발용 서버(8443~8445)와 개발용 DB(relay)는 건드리지 않는다.
  슬롯 i의 포트: relay 18443+10i, sec-a 18444+10i, pub-b 18445+10i. DB: relay_lab_i (없으면 만든다)
"""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import psycopg

from .common import CERTS, ROOT

RELAY_JAR = "relay/target/relay-0.1.0-SNAPSHOT.jar"
PROV_JAR = "provider-mock/target/provider-mock-0.1.0-SNAPSHOT.jar"
DB_HOST = os.environ.get("LAB_DB_HOST", "localhost:5432")
DB_USER = os.environ.get("RELAY_DB_USER", "relay")
DB_PASSWORD = os.environ.get("RELAY_DB_PASSWORD", "relay")
ADMIN_DB_URL = f"postgresql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}/relay"


def port_free(p):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", p)) != 0


def preflight(slots):
    for jar in (RELAY_JAR, PROV_JAR):
        if not (ROOT / jar).exists():
            sys.exit(f"{jar} 가 없습니다. relay와 provider-mock에서 mvn package -DskipTests 를 먼저 하세요.")
    for i in slots:
        for p in range(18443 + 10 * i, 18446 + 10 * i):
            if not port_free(p):
                sys.exit(f"포트 {p}가 사용 중입니다. 다른 실험이 돌고 있는지 확인하세요.")


class Stack:
    def __init__(self, name, relay_off="", prov_off="", slot=0, relay_env=None, java_opts=()):
        self.name, self.relay_off, self.prov_off = name, relay_off, prov_off
        self.relay_env, self.java_opts = relay_env or {}, list(java_opts)
        base = 18443 + 10 * slot
        self.relay_port = base
        self.prov = {"sec-a": base + 1, "pub-b": base + 2}
        self.db_name = f"relay_lab_{slot}"
        self.db_url = f"postgresql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}/{self.db_name}"
        self.dir = ROOT / ".lab-work" / name
        self.dir.mkdir(parents=True, exist_ok=True)
        self.anchor_file = self.dir / "anchors.jsonl"
        self.procs, self.logs = {}, []

    def _spawn(self, key, cwd, jar, extra):
        log = open(self.dir / f"{key}.log", "w")
        self.logs.append(log)
        self.procs[key] = subprocess.Popen(["java", *self.java_opts, "-jar", str(ROOT / jar)], cwd=ROOT / cwd,
                                           env={**os.environ, "CERT_DIR": str(CERTS), **extra},
                                           stdout=log, stderr=subprocess.STDOUT)

    def start_provider(self, pid):
        self._spawn(pid, "provider-mock", PROV_JAR, {
            "PROVIDER_ID": pid, "PROVIDER_PORT": str(self.prov[pid]), "PROVIDER_DISABLED_DEFENSES": self.prov_off})

    def wait(self, key, port, timeout=90):
        end = time.time() + timeout
        while port_free(port):
            if self.procs[key].poll() is not None or time.time() > end:
                raise RuntimeError(f"{self.name}/{key} 가 뜨지 않음. 로그: {self.dir / (key + '.log')}")
            time.sleep(0.2)

    def start(self, providers=("sec-a", "pub-b")):
        with psycopg.connect(ADMIN_DB_URL, autocommit=True) as c:
            if not c.execute("SELECT 1 FROM pg_database WHERE datname=%s", (self.db_name,)).fetchone():
                c.execute(f"CREATE DATABASE {self.db_name} ENCODING 'UTF8' TEMPLATE template0")
        self._spawn("relay", "relay", RELAY_JAR, {
            "SERVER_PORT": str(self.relay_port), "RELAY_DB_URL": f"jdbc:postgresql://{DB_HOST}/{self.db_name}",
            "RELAY_DISABLED_DEFENSES": self.relay_off, "RELAY_EVAL_HOOKS": "true",
            "ANCHOR_DIR": str(self.dir), "ANCHOR_INTERVAL": "3600", **self.relay_env})
        for pid in providers:
            self.start_provider(pid)
        self.wait("relay", self.relay_port)
        for pid in providers:
            self.wait(pid, self.prov[pid])
        time.sleep(1)   # 시작 직후 한 번 도는 앵커 작업이 끝난 뒤에 비운다
        with psycopg.connect(self.db_url, autocommit=True) as c:
            c.execute("TRUNCATE audit_anchor, audit_event, issued_token, transfer_request, delegation_item, delegation, "
                      "agent_agreement, agent, subject_key, subject CASCADE")
            for pid, port in self.prov.items():
                c.execute("UPDATE provider SET base_url=%s WHERE id=%s", (f"https://localhost:{port}", pid))
        self.anchor_file.write_text("")   # 앵커는 DB와 한 쌍이라 같이 비운다

    def system(self, ca):
        from .systems import CSystem
        return CSystem(self.name, ca, self.anchor_file, self.db_url, self.relay_port, self.prov)

    def kill(self, key):
        p = self.procs.pop(key, None)
        if p:
            p.terminate()
            try:
                p.wait(timeout=15)
            except subprocess.TimeoutExpired:
                p.kill()

    def stop(self):
        for p in self.procs.values():
            p.terminate()
        for k in list(self.procs):
            self.kill(k)
        for lg in self.logs:
            lg.close()

    def __enter__(self):
        try:
            self.start()
        except BaseException:
            self.stop()
            raise
        return self

    def __exit__(self, *a):
        self.stop()
