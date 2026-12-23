"""4단계 부하 측정: 보안 기능을 켰을 때와 껐을 때의 지연(p50/p95/p99)과 처리량.

  cd C:\\포트폴리오\\Mydata-Relay
  python attack-lab/bench.py            # results/perf.csv, results/perf-env.json
  python attack-lab/bench.py --quick

설정:
  full            전체 방어
  no-encryption   기관이 평문 응답(D9 끔)
  no-checks       검증·토큰 방어 끔(D1 D4 D5 D6 D6R D8 / D2 D3 D7). 암호화와 감사 로그는 켬
  no-checks-noenc 위에 암호화도 끔
  minimal         위에 감사 로그 추가도 끔(AUDIT)

측정 방법: 설정마다 서버와 DB를 따로 띄워 두고 충분히 데운 뒤, 라운드마다 설정 순서를 섞어 하나씩 번갈아 잰다.
한 설정을 몰아서 재면 JIT 워밍업과 머신 상태 변화가 설정 차이로 보인다(처음 방식에서 실제로 그랬다).
비교는 같은 라운드 안에서 full과의 비율로 한다. 재는 동안 나머지 서버는 놀고 있다.
요청 서명은 미리 계산한다(클라이언트 서명 비용 제외).
"""
import argparse
import csv
import http.client
import json
import os
import platform
import random
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab.common import CA, ROOT  # noqa: E402
from lab.stack import Stack, preflight  # noqa: E402

CONFIGS = {
    "full": ("", ""),
    "no-encryption": ("", "D9"),
    "no-checks": ("D1,D4,D5,D6,D6R,D8", "D2,D3,D7"),
    "no-checks-noenc": ("D1,D4,D5,D6,D6R,D8", "D2,D3,D7,D9"),
    "minimal": ("D1,D4,D5,D6,D6R,D8,AUDIT", "D2,D3,D7,D9"),
}


def pct(sorted_ms, q):
    return sorted_ms[min(len(sorted_ms) - 1, int(q / 100 * len(sorted_ms)))]


class Target:
    """데워 둔 설정 하나. 대리인과 위임은 계속 같은 것을 쓰고 nonce만 매번 다르다."""

    def __init__(self, stack, ca):
        self.stack = stack
        self.ident, _, _, self.delegation = stack.system(ca).setup(limit=10_000_000)

    def load(self, conc, total):
        reqs = []
        for _ in range(total):
            raw = json.dumps({"delegationId": self.delegation, "providerId": "sec-a", "fields": ["balance", "holdings"],
                              "nonce": secrets.token_hex(8), "idempotencyKey": secrets.token_hex(8)}).encode()
            reqs.append((raw, self.ident.sign(raw)))
        it, lock, lat, errors = iter(reqs), threading.Lock(), [], []
        gate = threading.Barrier(conc + 1)

        def worker():
            conn = http.client.HTTPSConnection("localhost", self.stack.relay_port, context=self.ident.ctx, timeout=30)
            conn.connect()   # TLS 연결 수립은 측정에서 뺀다
            gate.wait()
            while True:
                with lock:
                    item = next(it, None)
                if item is None:
                    break
                t0 = time.perf_counter()
                conn.request("POST", "/relay/v1/transfer-requests", body=item[0],
                             headers={"Content-Type": "application/json", "X-Body-Signature": item[1]})
                r = conn.getresponse()
                r.read()
                lat.append((time.perf_counter() - t0) * 1000)
                if r.status != 201:
                    errors.append(r.status)
            conn.close()

        ths = [threading.Thread(target=worker) for _ in range(conc)]
        for t in ths:
            t.start()
        gate.wait()
        t0 = time.perf_counter()
        for t in ths:
            t.join()
        elapsed = time.perf_counter() - t0
        if len(lat) != total:
            raise RuntimeError(f"{self.stack.name}: {total}건 중 {len(lat)}건만 끝남")
        lat.sort()
        return [total, len(errors), *(round(pct(lat, q), 2) for q in (50, 95, 99)), round(total / elapsed, 1)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    out = ROOT / (a.out or ("results-quick" if a.quick else "results"))
    out.mkdir(exist_ok=True)
    slots = range(4, 4 + len(CONFIGS))
    preflight(slots)
    rounds, plan, warm = (2, [(1, 40), (16, 160)], 300) if a.quick else (12, [(1, 100), (16, 600)], 3000)
    rng, rows, stacks, ca = random.Random(20261228), [], [], CA()
    try:
        targets = {}
        for slot, (name, (roff, poff)) in zip(slots, CONFIGS.items()):
            st = Stack(f"bench-{name}", roff, poff, slot, java_opts=("-Xms256m", "-Xmx512m"))
            stacks.append(st)
            st.start(providers=("sec-a",))
            targets[name] = Target(st, ca)
        for name, t in targets.items():
            print(f"워밍업 {name}: {t.load(16, warm)}", flush=True)
        for rnd in range(1, rounds + 1):
            for conc, total in plan:
                order = list(targets)
                rng.shuffle(order)
                for name in order:
                    rows.append([name, conc, rnd, *targets[name].load(conc, total)])
            print(f"라운드 {rnd}/{rounds}", flush=True)
    finally:
        for st in stacks:
            st.stop()
    with open(out / "perf.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["config", "concurrency", "round", "requests", "errors", "p50_ms", "p95_ms", "p99_ms", "rps"])
        w.writerows(rows)

    def sh(*c):
        r = subprocess.run(c, capture_output=True, text=True, cwd=ROOT)
        return (r.stdout or r.stderr).strip()
    env = {"cpu_count": os.cpu_count(), "platform": platform.platform(), "python": platform.python_version(),
           "java": [x for x in sh("java", "-version").splitlines() if "Picked up" not in x],
           "git_commit": sh("git", "rev-parse", "--short", "HEAD"),
           "git_dirty": bool(sh("git", "status", "--porcelain", "--", "relay", "provider-mock", "attack-lab")),
           "quick": a.quick, "warmup_requests": warm, "plan": plan, "rounds": rounds}
    (out / "perf-env.json").write_text(json.dumps(env, ensure_ascii=False, indent=2), encoding="utf-8")
    print("결과:", out / "perf.csv")


if __name__ == "__main__":
    main()
