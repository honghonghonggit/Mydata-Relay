"""4단계 기관 장애 시나리오. relay는 기관이 죽거나 멈춰도 멈추지 않고 FAILED로 기록해야 한다.

  python attack-lab/faults.py   → results/faults.csv
시나리오: (1) 기관 프로세스를 끈다 (2) 기관을 멈춘다(SIGSTOP, 응답 없음) (3) 복구 후 정상 처리
"""
import csv
import os
import signal
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import psycopg  # noqa: E402

from lab.common import CA, ROOT  # noqa: E402
from lab.stack import Stack, port_free, wait_port  # noqa: E402
from lab.systems import CSystem  # noqa: E402

DB_URL = os.environ.get("RELAY_DB_URL_PY", "postgresql://relay:relay@localhost:5432/relay")


def main():
    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    for p in (8443, 8444, 8445):
        if not port_free(p):
            sys.exit(f"포트 {p}가 사용 중입니다.")
    rows = []
    st = Stack("faults", ROOT / ".lab-work", relay_env={"RELAY_PROVIDER_READ_TIMEOUT_MS": "3000"})
    st.start()
    try:
        st.reset(DB_URL)
        c = CSystem("faults", CA(), st.dir / "anchors.jsonl", DB_URL)
        ident, aid, subj, d = c.setup()

        def attempt(label, expect_status, expect_failure=None, max_ms=None):
            t0 = time.perf_counter()
            status, body = c.request(ident, d, ["balance"])
            ms = (time.perf_counter() - t0) * 1000
            st_name = (body or {}).get("status")
            fail = ((body or {}).get("payload") or {}).get("failure") if isinstance(body, dict) else None
            ok = st_name == expect_status and (expect_failure is None or fail == expect_failure) and (max_ms is None or ms <= max_ms)
            rows.append([label, expect_status, expect_failure or "", st_name, fail or "", round(ms), "PASS" if ok else "FAIL"])
            print(f"  {'PASS' if ok else 'FAIL'}  {label}: {st_name} {fail or ''} {ms:.0f}ms", flush=True)

        attempt("정상(기준)", "COMPLETED")
        st.kill("sec-a")
        attempt("기관 프로세스 종료 → 연결 거부", "FAILED", "PROVIDER_UNREACHABLE", 4000)
        st.start_provider("sec-a")
        wait_port(8444)
        time.sleep(1.5)
        attempt("기관 재시작 후 새 요구 정상", "COMPLETED")
        pid = st.procs["sec-a"].pid
        os.kill(pid, signal.SIGSTOP)
        try:
            attempt("기관 멈춤(응답 없음) → 시간 초과", "FAILED", "PROVIDER_TIMEOUT", 15000)
        finally:
            os.kill(pid, signal.SIGCONT)
        time.sleep(1)
        attempt("기관 복구 후 새 요구 정상", "COMPLETED")
        # relay 자체는 기관 장애 중에도 거절 판정을 계속한다
        st.kill("sec-a")
        status, body = c.request(ident, d, ["trades"])
        ok = (body or {}).get("reason") == "FIELD_NOT_DELEGATED"
        rows.append(["기관 장애 중에도 범위 밖 요구는 거절", "REJECTED", "", (body or {}).get("status"), "", 0, "PASS" if ok else "FAIL"])
        print(f"  {'PASS' if ok else 'FAIL'}  기관 장애 중 거절 판정 유지", flush=True)
        # 감사 로그에 장애가 남았는지, 사슬이 멀쩡한지
        s, v = c.api("GET", "/admin/audit/verify")
        n_failed = psycopg.connect(DB_URL).execute("SELECT count(*) FROM audit_event WHERE event_type='TRANSFER_FAILED'").fetchone()[0]
        ok = v["ok"] and n_failed >= 2
        rows.append(["감사 로그에 장애 기록, 사슬 정상", "ok", "", f"failed_events={n_failed} ok={v['ok']}", "", 0, "PASS" if ok else "FAIL"])
        print(f"  {'PASS' if ok else 'FAIL'}  감사 로그 TRANSFER_FAILED={n_failed}, 검증 ok={v['ok']} {v['problems'][:3]}", flush=True)
    finally:
        st.stop()
    with open(out / "faults.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["scenario", "expected_status", "expected_failure", "observed_status", "observed_failure", "latency_ms", "result"])
        w.writerows(rows)
    sys.exit(0 if all(r[-1] == "PASS" for r in rows) else 1)


if __name__ == "__main__":
    main()
