"""4단계 철회 동시성 실험. 철회와 요구가 동시에 올 때 "철회 이후에 전달된 요구"가 있는지 DB의 시각으로 직접 센다.

  python attack-lab/concurrency.py [--quick]   → results/concurrency.csv, results/concurrency.md

두 번째 실험(results/burst.csv): 동시에 몰아 보낸 요구가 호출 한도와 nonce 검사를 넘는지. no-lock(D8L)은 접수 잠금만 끈 것.

설정: full(철회 재확인 켬) / no-recheck(D6R: 기관 호출 뒤 재확인만 끔) / no-revocation-check(D6: 철회 확인 전부 끔)
시도마다 새 정보주체·위임·대리인. 워커 8개가 요구를 계속 보내는 중에 철회한다.
서버 쪽 판정: 위임 행의 revoked_at보다 늦은 completed_at을 가진 COMPLETED 요구 = 위반(철회 뒤에 전달됨).
클라이언트 쪽 판정: 철회 응답을 받은 뒤에 보낸 요구가 전달됨(T6b와 같은 기준).
"""
import argparse
import csv
import sys
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import psycopg  # noqa: E402

from lab.common import CA, ROOT, race  # noqa: E402
from lab.stack import Stack, preflight  # noqa: E402
from lab.systems import BURST, LIMIT_T8  # noqa: E402

BURST_CONFIGS = {"full": "", "no-lock": "D8L"}
CONFIGS = {"full": "", "no-recheck": "D6R", "no-revocation-check": "D6"}


def run_config(name, off, slot, trials):
    viol_total = viol_trials = client_ok = completed = blocked = inflight_total = 0
    with Stack(f"conc-{name}", relay_off=off, slot=slot) as st, psycopg.connect(st.db_url, autocommit=True) as db:
        c = st.system(CA())
        for _ in range(trials):
            ident, aid, subj, d = c.setup()
            ok, inflight, _ = race(lambda: c.delivered(c.request(ident, d, ["balance"])),
                                   lambda: c.api("DELETE", f"/api/delegations/{d}?subjectId={subj}"))
            v, comp, blk = db.execute(
                "SELECT count(*) FILTER (WHERE t.status='COMPLETED' AND t.completed_at > d.revoked_at), "
                "count(*) FILTER (WHERE t.status='COMPLETED'), count(*) FILTER (WHERE t.status='REVOKED') "
                "FROM transfer_request t JOIN delegation d ON d.id=t.delegation_id WHERE d.id=%s", (d,)).fetchone()
            viol_total += v
            viol_trials += v > 0
            completed += comp
            blocked += blk
            client_ok += ok
            inflight_total += inflight
    return [name, trials, completed, blocked, viol_total, viol_trials, client_ok, inflight_total]


def run_burst(name, off, slot, trials):
    """새 대리인(한도 분당 5회)이 요구 30개를 한꺼번에 보낸다. 같은 nonce 30개도 한꺼번에 보낸다."""
    passed, same_nonce = [], []
    with Stack(f"burst-{name}", relay_off=off, slot=slot) as st, ThreadPoolExecutor(BURST) as ex:
        c = st.system(CA())
        for _ in range(trials):
            ident, _, _, d = c.setup(limit=LIMIT_T8)
            passed.append(sum(ex.map(lambda _: c.delivered(c.request(ident, d, ["balance"])), range(BURST))))
            ident, _, _, d = c.setup()
            same_nonce.append(sum(ex.map(lambda _: c.delivered(c.request(ident, d, ["balance"], nonce="same")), range(BURST))))
    return [name, trials, BURST, LIMIT_T8, sum(n > LIMIT_T8 for n in passed), max(passed), sum(n > 1 for n in same_nonce), max(same_nonce)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    out = ROOT / (a.out or ("results-quick" if a.quick else "results"))
    out.mkdir(exist_ok=True)
    preflight(range(len(CONFIGS)))
    trials = 10 if a.quick else 60
    with ProcessPoolExecutor(len(CONFIGS)) as pool:   # 설정 3개를 서로 다른 슬롯(포트, DB)에서 동시에
        rows = [f.result() for f in [pool.submit(run_config, n, off, i, trials) for i, (n, off) in enumerate(CONFIGS.items())]]
        burst = [f.result() for f in [pool.submit(run_burst, n, off, i, trials) for i, (n, off) in enumerate(BURST_CONFIGS.items())]]
    with open(out / "burst.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["config", "trials", "burst", "limit", "trials_over_limit", "max_delivered", "trials_nonce_reused", "max_same_nonce_delivered"])
        w.writerows(burst)
    for r in rows + burst:
        print(" ", r, flush=True)
    hdr = ["config", "trials", "completed_requests", "revoked_in_flight", "server_violations", "trials_with_violation",
           "client_post_ack_delivered_trials", "client_inflight_completed"]
    with open(out / "concurrency.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(hdr)
        w.writerows(rows)
    md = ["# 철회 동시성 결과 (자동 생성)", "",
          "서버 위반 = 철회 시각(revoked_at)보다 늦게 완료(completed_at)된 COMPLETED 요구. 철회 중 차단 = 기관 호출 중에 철회돼 재확인에서 막힌 요구.", "",
          "| 설정 | 시도 | 완료된 요구 | 철회 중 차단 | 서버 위반 | 위반이 있던 시도 | 철회 응답 뒤 전달된 시도(클라이언트) | 진행 중 완료(클라이언트) |",
          "|---|---|---|---|---|---|---|---|"]
    md += ["| " + " | ".join(str(x) for x in r) + " |" for r in rows]
    (out / "concurrency.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n결과:", out / "concurrency.csv")


if __name__ == "__main__":
    main()
