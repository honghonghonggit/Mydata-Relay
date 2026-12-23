"""4단계 철회 동시성 실험. 철회와 요구가 동시에 올 때 "철회 이후에 전달된 요구"가 있는지 DB의 시각으로 직접 센다.

  python attack-lab/concurrency.py [--quick]   → results/concurrency.csv, results/concurrency.md

설정: full(철회 재확인 켬) / no-recheck(D6R: 기관 호출 뒤 재확인만 끔) / no-revocation-check(D6: 철회 확인 전부 끔)
시도마다 새 정보주체·위임·대리인. 워커 8개가 요구를 계속 보내는 중에 철회한다.
서버 쪽 판정: 위임 행의 revoked_at보다 늦은 completed_at을 가진 COMPLETED 요구 = 위반(철회 뒤에 전달됨).
클라이언트 쪽 판정: 철회 응답을 받은 뒤에 보낸 요구가 전달됨(T6b와 같은 기준).
"""
import argparse
import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import psycopg  # noqa: E402

from lab.common import CA, ROOT, race  # noqa: E402
from lab.stack import Stack, port_free  # noqa: E402
from lab.systems import CSystem  # noqa: E402
import os  # noqa: E402

DB_URL = os.environ.get("RELAY_DB_URL_PY", "postgresql://relay:relay@localhost:5432/relay")
CONFIGS = {"full": "", "no-recheck": "D6R", "no-revocation-check": "D6"}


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
    trials = 20 if a.quick else 60
    ca = CA()
    rows = []
    for name, off in CONFIGS.items():
        print(f"== {name}", flush=True)
        st = Stack(f"conc-{name}", ROOT / ".lab-work", relay_off=off)
        st.start()
        try:
            st.reset(DB_URL)
            c = CSystem(name, ca, st.dir / "anchors.jsonl", DB_URL)
            db = psycopg.connect(DB_URL, autocommit=True)
            viol_total = viol_trials = client_ok = completed = blocked = inflight_total = 0
            for k in range(trials):
                ident, aid, subj, d = c.setup()
                ok, inflight, _ = race(lambda: c.delivered(c.request(ident, d, ["balance"])),
                                       lambda: c.api("DELETE", f"/api/delegations/{d}?subjectId={subj}"))
                v, comp, blk = db.execute(
                    "SELECT count(*) FILTER (WHERE t.status='COMPLETED' AND t.completed_at > d.revoked_at), "
                    "count(*) FILTER (WHERE t.status='COMPLETED'), count(*) FILTER (WHERE t.status='REVOKED') "
                    "FROM transfer_request t JOIN delegation d ON d.id=t.delegation_id WHERE d.id=%s", (d,)).fetchone()
                viol_total += v
                viol_trials += 1 if v else 0
                completed += comp
                blocked += blk
                client_ok += 1 if ok else 0
                inflight_total += inflight
            rows.append([name, trials, completed, blocked, viol_total, viol_trials, client_ok, inflight_total])
            print(f"  trials={trials} completed={completed} revoked_in_flight={blocked} violations={viol_total} "
                  f"(trials {viol_trials}) client_post_ack_delivered_trials={client_ok} inflight_client={inflight_total}", flush=True)
        finally:
            st.stop()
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
