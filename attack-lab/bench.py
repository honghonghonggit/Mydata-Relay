"""4단계 부하 측정: 보안 기능을 켰을 때와 껐을 때의 지연(p50/p95/p99)과 처리량.

  cd C:\\포트폴리오\\Mydata-Relay
  python attack-lab/bench.py            # results/perf.csv, results/perf.md
  python attack-lab/bench.py --quick

설정(같은 서버, 같은 DB, 같은 요청 집합):
  full            전체 방어
  no-encryption   기관이 평문 응답(D9 끔)
  no-checks       검증·토큰 방어 끔(D1 D4 D5 D6 D6R D8 / D2 D3 D7). 암호화와 감사 로그는 켬
  no-checks-noenc 위에 암호화도 끔
  minimal         위에 감사 로그 추가도 끔(AUDIT). relay가 하는 최소 일: 접속 확인, 상태 기록, 기관 호출
요청은 서명을 미리 계산해 두고(클라이언트 서명 비용 제외) 워커가 keep-alive 연결로 보낸다.
로컬 한 대에서 클라이언트, relay, 기관, DB가 같이 돌므로 절대값이 아니라 설정 간 상대 비교로 읽는다.
"""
import argparse
import csv
import json
import os
import platform
import secrets
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import http.client  # noqa: E402

from lab.common import CA, ROOT  # noqa: E402
from lab.stack import Stack, port_free  # noqa: E402
from lab.systems import CSystem  # noqa: E402

DB_URL = os.environ.get("RELAY_DB_URL_PY", "postgresql://relay:relay@localhost:5432/relay")
CONFIGS = {
    "full": ("", ""),
    "no-encryption": ("", "D9"),
    "no-checks": ("D1,D4,D5,D6,D6R,D8", "D2,D3,D7"),
    "no-checks-noenc": ("D1,D4,D5,D6,D6R,D8", "D2,D3,D7,D9"),
    "minimal": ("D1,D4,D5,D6,D6R,D8,AUDIT", "D2,D3,D7,D9"),
}


def pct(sorted_ms, q):
    i = min(len(sorted_ms) - 1, max(0, int(round(q / 100 * len(sorted_ms) + 0.5)) - 1))
    return sorted_ms[i]


def run_load(c, ident, delegation, conc, total, warm):
    reqs = []
    for _ in range(total + warm):
        raw = json.dumps({"delegationId": delegation, "providerId": "sec-a", "fields": ["balance", "holdings"],
                          "nonce": secrets.token_hex(8), "idempotencyKey": secrets.token_hex(8)}).encode()
        reqs.append((raw, ident.sign(raw)))
    idx, lock = [0], threading.Lock()
    lat, errors = [], [0]

    def worker():
        conn = http.client.HTTPSConnection("localhost", 8443, context=ident.ctx, timeout=30)
        while True:
            with lock:
                i = idx[0]
                idx[0] += 1
            if i >= len(reqs):
                break
            raw, sig = reqs[i]
            t0 = time.perf_counter()
            try:
                conn.request("POST", "/relay/v1/transfer-requests", body=raw,
                             headers={"Content-Type": "application/json", "X-Body-Signature": sig})
                r = conn.getresponse()
                r.read()
                ok = r.status == 201
            except Exception:
                ok = False
                conn.close()
                conn = http.client.HTTPSConnection("localhost", 8443, context=ident.ctx, timeout=30)
            dt = (time.perf_counter() - t0) * 1000
            if i >= warm:
                with lock:
                    lat.append(dt)
                    if not ok:
                        errors[0] += 1
        conn.close()

    # 워밍업 구간은 처음 warm개 요청이며 기록하지 않는다. 측정 시작 시각은 첫 측정 요청 직전으로 잡는다.
    t_start = [None]
    orig_worker = worker

    def timed_worker():
        orig_worker()
    ths = [threading.Thread(target=timed_worker) for _ in range(conc)]
    # 워밍업을 먼저 순차로 소화해 JIT와 연결을 데운 뒤 측정한다.
    warm_conn = http.client.HTTPSConnection("localhost", 8443, context=ident.ctx, timeout=30)
    for i in range(warm):
        raw, sig = reqs[i]
        warm_conn.request("POST", "/relay/v1/transfer-requests", body=raw,
                          headers={"Content-Type": "application/json", "X-Body-Signature": sig})
        warm_conn.getresponse().read()
    warm_conn.close()
    idx[0] = warm
    t0 = time.perf_counter()
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    elapsed = time.perf_counter() - t0
    lat.sort()
    return {"n": len(lat), "errors": errors[0], "p50": pct(lat, 50), "p95": pct(lat, 95), "p99": pct(lat, 99),
            "mean": statistics.fmean(lat), "rps": len(lat) / elapsed}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    out = ROOT / (a.out or ("results-quick" if a.quick else "results"))
    out.mkdir(exist_ok=True)
    for p in (8443, 8444, 8445):
        if not port_free(p):
            sys.exit(f"포트 {p}가 사용 중입니다.")
    repeats, plan = (1, [(1, 60), (8, 200)]) if a.quick else (3, [(1, 400), (16, 2500)])
    warm = 30 if a.quick else 150
    ca = CA()
    rows = []
    for name, (roff, poff) in CONFIGS.items():
        print(f"== {name}", flush=True)
        st = Stack(f"bench-{name}", ROOT / ".lab-work", roff, poff)
        st.start()
        try:
            st.reset(DB_URL)
            c = CSystem(name, ca, st.dir / "anchors.jsonl", DB_URL)
            ident, aid, subj, d = c.setup(limit=10_000_000)
            for conc, total in plan:
                for rep in range(1, repeats + 1):
                    r = run_load(c, ident, d, conc, total, warm)
                    rows.append([name, conc, rep, r["n"], r["errors"], round(r["p50"], 2), round(r["p95"], 2),
                                 round(r["p99"], 2), round(r["mean"], 2), round(r["rps"], 1)])
                    print(f"  c={conc:2} rep={rep} n={r['n']} err={r['errors']} p50={r['p50']:.1f} p95={r['p95']:.1f} "
                          f"p99={r['p99']:.1f} rps={r['rps']:.0f}", flush=True)
        finally:
            st.stop()
    with open(out / "perf.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["config", "concurrency", "repeat", "requests", "errors", "p50_ms", "p95_ms", "p99_ms", "mean_ms", "rps"])
        w.writerows(rows)
    def sh(*c):
        r = subprocess.run(c, capture_output=True, text=True, cwd=ROOT)
        return (r.stdout or r.stderr).strip()
    env = {"cpu_count": os.cpu_count(), "platform": platform.platform(), "python": platform.python_version(),
           "java": sh("java", "-version").splitlines()[0:2], "git_commit": sh("git", "rev-parse", "--short", "HEAD"),
           "git_dirty": bool(sh("git", "status", "--porcelain", "--", "relay", "provider-mock", "attack-lab", "scripts")),
           "quick": a.quick, "warmup": warm, "plan": plan, "repeats": repeats}
    (out / "perf-env.json").write_text(json.dumps(env, ensure_ascii=False, indent=2), encoding="utf-8")
    # 요약: 설정×동시성 별로 반복의 중앙값
    lines = ["# 부하 측정 요약 (자동 생성)", "", f"CPU 코어 {env['cpu_count']}, 반복 {repeats}회의 중앙값. 클라이언트·relay·기관·DB가 한 대에서 돈다.",
             "", "| 설정 | 동시성 | p50(ms) | p95(ms) | p99(ms) | 처리량(req/s) | 오류 |", "|---|---|---|---|---|---|---|"]
    for name in CONFIGS:
        for conc, _ in plan:
            rs = [r for r in rows if r[0] == name and r[1] == conc]
            med = lambda i: statistics.median(r[i] for r in rs)
            lines.append(f"| {name} | {conc} | {med(5):.1f} | {med(6):.1f} | {med(7):.1f} | {med(9):.0f} | {sum(r[4] for r in rs)} |")
    (out / "perf.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n결과:", out / "perf.csv", out / "perf.md")


if __name__ == "__main__":
    main()
