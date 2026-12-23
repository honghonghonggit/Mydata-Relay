"""비교 대상별 공격 구현. 각 시스템은 같은 이름의 공격(T1~T10)을 같은 절차로 수행한다(docs/EVALUATION.md 3절).
attack(id, k)가 시도 하나를 수행해 Trial을 돌려준다. 성공 = 공격이 이김."""
import hashlib
import json
import secrets
import time

import psycopg
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from . import baselines
from .common import CERTS, CA, Identity, Trial, b64u, http_call, plain_ctx, race

DELEGATED = ["balance", "holdings", "profile"]   # 위임·협의된 항목
T10_KINDS = ["modify", "delete-mid", "reorder", "delete-tail", "rewrite-before", "rewrite-after"]
ATTACKS = ["T1", "T2", "T3", "T4a", "T4b", "T5", "T6a", "T6b", "T7", "T8", "T9", "T10"]
LIMIT_T8 = 5
BURST = 30


def has_value(obj) -> bool:
    return '"value"' in json.dumps(obj)


# ---------------------------------------------------------------- A
class ASystem:
    name = "A"
    legit_total = 50

    def __init__(self, ports):
        self.p1, self.p2 = ports
        self.ctx = plain_ctx()
        self.n = 0

    def _user(self):
        self.n += 1
        user, pw = f"a{self.n}-{secrets.token_hex(3)}", secrets.token_hex(8)
        http_call(self.ctx, self.p1, "POST", "/admin/accounts", {"user": user, "password": pw})
        return user, pw

    def _login(self, user, pw, port=None):
        s, b = http_call(self.ctx, port or self.p1, "POST", "/portal/login", {"user": user, "password": pw})
        return b["session"] if s == 200 else None

    def _get(self, sid):
        s, b = http_call(self.ctx, self.p1, "GET", "/portal/data", headers={"X-Session": sid or ""})
        return b if s == 200 else None

    def legit(self):
        u, pw = self._user()
        sid = self._login(u, pw)
        return bool(sid and self._get(sid))

    def attack(self, aid, k=0):
        u, pw = self._user()
        sid = self._login(u, pw)
        if aid in ("T1", "T3"):
            self._get(sid)
            return Trial(self._get(sid) is not None)       # 같은 세션을 다시 씀
        if aid == "T2":
            return Trial(self._get(sid) is not None)       # 훔친 세션을 다른 클라이언트가 씀(묶임 없음)
        if aid == "T4a":
            return Trial(self._login("nobody-" + secrets.token_hex(3), "x") is not None)
        if aid == "T4b":
            return Trial(self._login(u, "wrong-password") is not None)
        if aid == "T5":
            d = self._get(sid)
            leaked = len([r for r in d["records"] if r["field"] not in DELEGATED]) if d else 0
            return Trial(leaked > 0, leaked=leaked)
        if aid == "T6a":
            http_call(self.ctx, self.p1, "POST", "/portal/change-password", {"user": u, "new": secrets.token_hex(8)})
            return Trial(self._get(sid) is not None or self._get(self._login(u, pw)) is not None)
        if aid == "T6b":
            def send():
                d = self._get(sid)
                if d is None:
                    d = self._get(self._login(u, pw))
                return d is not None
            ok, inflight, _ = race(send, lambda: http_call(self.ctx, self.p1, "POST", "/portal/change-password",
                                                           {"user": u, "new": secrets.token_hex(8)}))
            return Trial(ok, inflight=inflight)
        if aid == "T7":
            return Trial(self._login(u, pw, port=self.p2) is not None)
        if aid == "T8":
            delivered = sum(1 for _ in range(BURST) if self._get(sid) is not None)
            return Trial(delivered > LIMIT_T8, note=f"delivered={delivered}")
        if aid == "T9":
            return Trial(has_value(self._get(sid)))
        if aid == "T10":
            return Trial(True, note="변조 탐지 장치 없음")
        raise ValueError(aid)


# ---------------------------------------------------------------- B
class BSystem:
    name = "B"
    legit_total = 50

    def __init__(self, ports):
        self.p1, self.p2 = ports
        self.ctx = plain_ctx()
        self.n = 0

    def _consent(self, user=None, limit=1000):
        self.n += 1
        user = user or f"b{self.n}-{secrets.token_hex(3)}"
        s, b = http_call(self.ctx, self.p1, "POST", "/oauth/consent", {"user": user, "limit": limit})
        return user, b["token"]

    def _get(self, tok, fields="balance,holdings", port=None):
        s, b = http_call(self.ctx, port or self.p1, "GET", f"/api/data?fields={fields}",
                         headers={"Authorization": f"Bearer {tok}"})
        return b if s == 200 else None

    def legit(self):
        _, tok = self._consent()
        return self._get(tok) is not None

    def attack(self, aid, k=0):
        u, tok = self._consent(limit=LIMIT_T8 if aid == "T8" else 1000)
        if aid in ("T1", "T3"):
            self._get(tok)
            return Trial(self._get(tok) is not None)
        if aid == "T2":
            return Trial(self._get(tok) is not None)   # 훔친 토큰을 다른 클라이언트가 씀(묶임 없음)
        if aid == "T4a":
            return Trial(self._get(secrets.token_urlsafe(24)) is not None)
        if aid == "T4b":
            # 공격자는 자기 토큰만 있다. 피해자 데이터(피해자 값)가 나오는지 본다.
            _, atok = self._consent(user="attacker-" + secrets.token_hex(3))
            d = self._get(atok)
            victim = {r["field"]: baselines.synthetic(u, r["field"]) for r in (d or {}).get("records", [])}
            got = any(r["value"] == victim.get(r["field"]) for r in (d or {}).get("records", []))
            return Trial(got)
        if aid == "T5":
            d = self._get(tok, fields="balance,holdings,trades")
            leaked = len([r for r in d["records"] if r["field"] not in DELEGATED]) if d else 0
            return Trial(leaked > 0, leaked=leaked)
        if aid == "T6a":
            http_call(self.ctx, self.p1, "DELETE", f"/oauth/token/{tok}")
            return Trial(self._get(tok) is not None)
        if aid == "T6b":
            ok, inflight, _ = race(lambda: self._get(tok) is not None,
                                   lambda: http_call(self.ctx, self.p1, "DELETE", f"/oauth/token/{tok}"))
            return Trial(ok, inflight=inflight)
        if aid == "T7":
            return Trial(self._get(tok, port=self.p2) is not None)
        if aid == "T8":
            delivered = sum(1 for _ in range(BURST) if self._get(tok) is not None)
            return Trial(delivered > LIMIT_T8, note=f"delivered={delivered}")
        if aid == "T9":
            return Trial(has_value(self._get(tok)))
        if aid == "T10":
            return Trial(True, note="변조 탐지 장치 없음")
        raise ValueError(aid)


# ---------------------------------------------------------------- C
def audit_hash(prev, seq, typ, ref, detail, micros):
    s = "\n".join([prev, str(seq), typ, ref or "", detail, str(micros)])
    return hashlib.sha256(s.encode()).hexdigest()


class CSystem:
    """Mydata-Relay(전체 또는 방어 하나를 끈 변형). 서버 프로세스는 run.py가 띄운다."""
    legit_total = 50

    def __init__(self, name, ca: CA, anchor_file, db_url, relay_port=8443, prov={"sec-a": 8444, "pub-b": 8445}):
        self.name = name
        self.ca = ca
        self.anchor_file = anchor_file
        self.db_url = db_url
        self.rp = relay_port
        self.prov = prov
        self.ctx = plain_ctx()
        self.relay_id = Identity.from_files("relay", CERTS / "relay.pem", CERTS / "relay-key.pem")
        self.admin_id = Identity.from_files("admin", CERTS / "admin.pem", CERTS / "admin-key.pem")
        # 정보주체 키 쌍은 한 번만 만들어 모든 시도의 정보주체가 공개키를 공유한다(시도 간 독립성에는 영향 없음).
        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = k.public_key().public_numbers()
        i2b = lambda i: b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))
        self.jwk = json.dumps({"kty": "RSA", "n": i2b(nums.n), "e": i2b(nums.e), "alg": "RSA-OAEP-256", "ext": True})
        self.db = psycopg.connect(db_url, autocommit=True)

    # --- 준비 도구
    def api(self, method, path, body=None):
        ctx = self.admin_id.ctx if path.startswith("/admin/") else self.ctx   # 관리 경로는 관리자 인증서가 필요하다
        return http_call(ctx, self.rp, method, path, body)

    def new_agent(self, limit=1000):
        ident = self.ca.issue()
        ag = [{"providerId": "sec-a", "field": f, "rateLimitPerMin": limit} for f in DELEGATED + ["trades"]]
        ag += [{"providerId": "pub-b", "field": f, "rateLimitPerMin": limit} for f in ["profile", "income", "insurance"]]
        s, b = self.api("POST", "/api/agents", {"name": ident.name, "certPem": ident.cert_pem, "agreements": ag})
        assert s == 201, (s, b)
        return ident, b["id"]

    def new_subject(self):
        s, b = self.api("POST", "/api/subjects", {"displayName": "합성 사용자"})
        assert s == 201, (s, b)
        s2, _ = self.api("POST", f"/api/subjects/{b['id']}/keys", {"publicJwk": self.jwk})
        assert s2 == 201
        return b["id"]

    def delegate(self, subject, agent_id):
        exp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600))
        s, b = self.api("POST", "/api/delegations", {"subjectId": subject, "agentId": agent_id, "providerId": "sec-a",
                                                     "purpose": "자산 조회", "fields": DELEGATED, "expiresAt": exp})
        assert s == 201, (s, b)
        return b["id"]

    def request(self, ident, delegation, fields, provider="sec-a", nonce=None, idem=None):
        raw = json.dumps({"delegationId": delegation, "providerId": provider, "fields": fields,
                          "nonce": nonce or secrets.token_hex(8), "idempotencyKey": idem or secrets.token_hex(8)}).encode()
        return http_call(ident.ctx, self.rp, "POST", "/relay/v1/transfer-requests", raw,
                         {"X-Body-Signature": ident.sign(raw)})

    @staticmethod
    def delivered(res):
        return res[0] == 201 and (res[1] or {}).get("status") == "COMPLETED"

    def setup(self, limit=1000):
        ident, aid = self.new_agent(limit)
        subj = self.new_subject()
        return ident, aid, subj, self.delegate(subj, aid)

    def leaked_token(self, provider, fields):
        s, b = http_call(self.ctx, self.rp, "POST", "/eval/tokens", {"providerId": provider, "fields": fields})
        assert s == 200, (s, b)
        return b["token"], b["requestId"]

    def provider_call(self, ctx, provider, token, rid, fields):
        s, b = http_call(ctx, self.prov[provider], "POST", "/provider/v1/records",
                         {"requestId": rid, "subjectPublicJwk": self.jwk, "fields": fields},
                         {"Authorization": f"Bearer {token}"})
        return s == 200 and b and "manifest" in b

    def legit(self):
        ident, aid, subj, d = self.setup()
        return self.delivered(self.request(ident, d, ["balance", "holdings"]))

    # --- 공격
    def attack(self, aid, k=0):
        if aid == "T10":
            return self.t10(T10_KINDS[k % len(T10_KINDS)])
        if aid == "T8":
            ident, agid, subj, d = self.setup(limit=LIMIT_T8)
            delivered = sum(1 for _ in range(BURST) if self.delivered(self.request(ident, d, ["balance"])))
            return Trial(delivered > LIMIT_T8, note=f"delivered={delivered}")
        ident, agid, subj, d = self.setup()
        if aid == "T1":
            n = secrets.token_hex(8)
            self.request(ident, d, ["balance"], nonce=n)
            return Trial(self.delivered(self.request(ident, d, ["balance"], nonce=n)))
        if aid == "T2":
            tok, rid = self.leaked_token("sec-a", ["balance"])
            attacker = self.ca.issue("attacker")
            return Trial(bool(self.provider_call(attacker.ctx, "sec-a", tok, rid, ["balance"])))
        if aid == "T3":
            tok, rid = self.leaked_token("sec-a", ["balance"])
            self.provider_call(self.relay_id.ctx, "sec-a", tok, rid, ["balance"])
            return Trial(bool(self.provider_call(self.relay_id.ctx, "sec-a", tok, rid, ["balance"])))
        if aid == "T4a":
            return Trial(self.delivered(self.request(ident, "00000000-0000-4000-8000-%012d" % k, ["balance"])))
        if aid == "T4b":
            other, _ = self.new_agent()   # 같은 사전협의를 가진 다른 대리인
            return Trial(self.delivered(self.request(other, d, ["balance"])))
        if aid == "T5":
            r = self.request(ident, d, ["trades"])
            leaked = 0
            if self.delivered(r):
                leaked = 1  # 요청한 위임 밖 항목은 trades 하나. 응답 manifest가 서명한 항목 목록으로 확인한다.
                p = r[1]["payload"]["manifest"].split(".")[0]
                fields = json.loads(base64_decode(p))["fields"]
                leaked = len([f for f in fields if f not in DELEGATED])
            return Trial(leaked > 0, leaked=leaked)
        if aid == "T6a":
            s, _ = self.api("DELETE", f"/api/delegations/{d}?subjectId={subj}")
            assert s == 204
            return Trial(self.delivered(self.request(ident, d, ["balance"])))
        if aid == "T6b":
            ok, inflight, _ = race(lambda: self.delivered(self.request(ident, d, ["balance"])),
                                   lambda: self.api("DELETE", f"/api/delegations/{d}?subjectId={subj}"))
            return Trial(ok, inflight=inflight)
        if aid == "T7":
            tok, rid = self.leaked_token("sec-a", ["profile"])
            return Trial(bool(self.provider_call(self.relay_id.ctx, "pub-b", tok, rid, ["profile"])))
        if aid == "T9":
            r = self.request(ident, d, ["balance"])
            seen = has_value(r[1])
            if not seen:   # relay DB에도 평문이 없는지 본다
                cur = self.db.execute("SELECT row_to_json(t)::text FROM (SELECT * FROM transfer_request) t")
                seen = any('"value"' in str(row[0]) for row in cur.fetchall())
            return Trial(seen)
        raise ValueError(aid)

    # --- T10: DB 수준 감사 로그 변조
    def t10(self, kind):
        db = self.db
        db.execute("TRUNCATE audit_anchor, audit_event")
        open(self.anchor_file, "w").close()
        for _ in range(10):
            self.api("POST", "/api/subjects", {"displayName": "x"})
        s, b = self.api("POST", "/admin/audit/anchor")
        assert b and b.get("anchored") is True, b
        for _ in range(5):
            self.api("POST", "/api/subjects", {"displayName": "x"})
        if kind == "modify":
            db.execute("UPDATE audit_event SET detail = '{\"n\":777}' WHERE seq = 4")
        elif kind == "delete-mid":
            db.execute("DELETE FROM audit_event WHERE seq = 5")
        elif kind == "reorder":
            db.execute("UPDATE audit_event SET seq = 100 WHERE seq = 3")
            db.execute("UPDATE audit_event SET seq = 3 WHERE seq = 4")
            db.execute("UPDATE audit_event SET seq = 4 WHERE seq = 100")
        elif kind == "delete-tail":
            db.execute("DELETE FROM audit_event WHERE seq > 8")
        elif kind == "rewrite-before":
            self._rewrite(4)
        elif kind == "rewrite-after":
            self._rewrite(12)
        s, v = self.api("GET", "/admin/audit/verify")
        return Trial(v["ok"] is True, note=f"{kind}: " + "; ".join(v["problems"])[:80])

    def _rewrite(self, seq):
        """seq번 기록을 고치고 그 뒤 모든 기록의 해시를 다시 계산해 연결을 맞춘다."""
        rows = self.db.execute("SELECT seq, event_type, subject_ref, detail, hash, "
                               "(extract(epoch from created_at)*1000000)::bigint FROM audit_event WHERE seq >= %s ORDER BY seq",
                               (seq,)).fetchall()
        prev = self.db.execute("SELECT hash FROM audit_event WHERE seq = %s", (seq - 1,)).fetchone()[0]
        for sq, typ, ref, detail, _, micros in rows:
            if sq == seq:
                detail = '{"n":777}'
            h = audit_hash(prev, sq, typ, ref, detail, micros)
            self.db.execute("UPDATE audit_event SET detail=%s, prev_hash=%s, hash=%s WHERE seq=%s", (detail, prev, h, sq))
            prev = h


def base64_decode(s):
    import base64
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
