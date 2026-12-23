"""3단계 평가 자동화. 명령 하나로 results/ 에 결과 CSV와 요약을 다시 만든다.

  cd C:\\포트폴리오\\Mydata-Relay
  python -m pip install -r attack-lab/requirements.txt
  python attack-lab/run.py            # 전체(수 분~수십 분)
  python attack-lab/run.py --quick    # 시도 수를 줄인 점검용(결과 파일은 results-quick/)

전제: certs/ 생성됨(scripts/gen-dev-certs.sh), PostgreSQL 실행 중, relay와 provider-mock jar 빌드됨
(mvn -f relay/pom.xml package -DskipTests, mvn -f provider-mock/pom.xml package -DskipTests).
8443, 8444, 8445, 8450~8453 포트가 비어 있어야 한다. 이 스크립트가 서버를 직접 띄우고 끈다.
"""
import argparse
import csv
import datetime
import json
import os
import platform
import random
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab import baselines  # noqa: E402
from lab.common import CA, CERTS, ROOT, plain_ctx, http_call, wilson  # noqa: E402
from lab.expected import EXPECTED, ORDER  # noqa: E402
from lab.systems import ASystem, BSystem, CSystem, ATTACKS  # noqa: E402

SEED = 20261228
DB_URL = os.environ.get("RELAY_DB_URL_PY", "postgresql://relay:relay@localhost:5432/relay")
RELAY_SIDE = {"D1", "D4", "D5", "D6", "D8", "D10A", "D10B"}
PROVIDER_SIDE = {"D2", "D3", "D7", "D9"}
VARIANTS = ["C"] + [f"C-D{x}" for x in ["1", "2", "3", "4", "5", "6", "7", "8", "9", "10A", "10B"]]
TRIALS = {"T8": 10, "T10": 30}
DEFAULT_TRIALS = 30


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


class CStack:
    """relay 1개 + 기관 2개(sec-a, pub-b)를 방어 스위치와 함께 띄운다."""

    def __init__(self, variant, work):
        self.variant = variant
        d = variant.split("-D")[1] if "-D" in variant else None
        self.relay_off = f"D{d}" if d and f"D{d}" in RELAY_SIDE else ""
        self.prov_off = f"D{d}" if d and f"D{d}" in PROVIDER_SIDE else ""
        self.anchor_dir = Path(work) / f"anchors-{variant}"
        self.anchor_dir.mkdir(parents=True, exist_ok=True)
        self.procs, self.logs = [], []

    def start(self):
        env = {**os.environ, "CERT_DIR": str(CERTS)}
        specs = [
            (ROOT / "relay", "relay/target/relay-0.1.0-SNAPSHOT.jar",
             {"RELAY_DISABLED_DEFENSES": self.relay_off, "RELAY_EVAL_HOOKS": "true",
              "ANCHOR_DIR": str(self.anchor_dir), "ANCHOR_INTERVAL": "3600"}, 8443),
            (ROOT / "provider-mock", "provider-mock/target/provider-mock-0.1.0-SNAPSHOT.jar",
             {"PROVIDER_ID": "sec-a", "PROVIDER_PORT": "8444", "PROVIDER_DISABLED_DEFENSES": self.prov_off}, 8444),
            (ROOT / "provider-mock", "provider-mock/target/provider-mock-0.1.0-SNAPSHOT.jar",
             {"PROVIDER_ID": "pub-b", "PROVIDER_PORT": "8445", "PROVIDER_DISABLED_DEFENSES": self.prov_off}, 8445),
        ]
        for cwd, jar, extra, port in specs:
            log = open(self.anchor_dir / f"{Path(jar).stem}-{port}.log", "w")
            self.logs.append(log)
            self.procs.append(subprocess.Popen(["java", "-jar", str(ROOT / jar)], cwd=cwd, env={**env, **extra},
                                               stdout=log, stderr=subprocess.STDOUT))
        for *_, port in specs:
            if not wait_port(port):
                raise RuntimeError(f"포트 {port}가 열리지 않음. 로그: {self.anchor_dir}")
        time.sleep(1.5)

    def stop(self):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            try:
                p.wait(timeout=20)
            except subprocess.TimeoutExpired:
                p.kill()
        for lg in self.logs:
            lg.close()


def reset_db():
    import psycopg
    with psycopg.connect(DB_URL, autocommit=True) as c:
        c.execute("TRUNCATE audit_anchor, audit_event, issued_token, transfer_request, delegation_item, delegation, "
                  "agent_agreement, agent, subject_key, subject CASCADE")


def run_system(system, quick, rows, out):
    t0 = time.time()
    for aid in ATTACKS:
        n = TRIALS.get(aid, DEFAULT_TRIALS)
        if quick:
            n = 6 if aid == "T10" else 3
        ok = leaked = inflight = 0
        notes = []
        kinds = {}
        for k in range(n):
            tr = system.attack(aid, k)
            ok += tr.success
            leaked += tr.leaked
            inflight += tr.inflight
            if aid == "T10":
                kind = tr.note.split(":")[0]
                kinds.setdefault(kind, [0, 0])
                kinds[kind][0] += tr.success
                kinds[kind][1] += 1
        lo, hi = wilson(ok, n)
        rows.append([system.name, aid, n, ok, round(100 * ok / n, 1), round(100 * lo, 1), round(100 * hi, 1), leaked, inflight])
        if aid == "T10":
            for kind, (s, m) in kinds.items():
                lo, hi = wilson(s, m)
                rows.append([system.name, f"T10:{kind}", m, s, round(100 * s / m, 1), round(100 * lo, 1), round(100 * hi, 1), 0, 0])
        print(f"  {system.name:7} {aid:4} {ok}/{n}", flush=True)
    # 정상 요구 오차단율
    m = 5 if quick else system.legit_total
    blocked = sum(0 if system.legit() else 1 for _ in range(m))
    lo, hi = wilson(blocked, m)
    rows.append([system.name, "FALSE_BLOCK", m, blocked, round(100 * blocked / m, 1), round(100 * lo, 1), round(100 * hi, 1), 0, 0])
    print(f"  {system.name:7} 정상 요구 오차단 {blocked}/{m}  ({time.time() - t0:.0f}s)", flush=True)


def write_outputs(rows, out, meta):
    out.mkdir(exist_ok=True)
    with open(out / "results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["system", "attack", "trials", "successes", "success_pct", "ci95_low_pct", "ci95_high_pct",
                    "leaked_fields", "inflight_completed"])
        w.writerows(rows)
    (out / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    # 요약: 성공률 표와 예상과의 차이
    by = {(r[0], r[1]): r for r in rows}
    systems = list(dict.fromkeys(r[0] for r in rows))
    lines = ["# 결과 요약 (자동 생성, 손으로 고치지 않는다)", "",
             f"실행 시각 {meta['finished_at']}, 시드 {meta['seed']}. 값은 공격 성공률(%), T10은 탐지 실패율(%).",
             "굵게 표시한 칸은 EVALUATION.md 4절의 예상과 다른 칸이다.", "",
             "| 대상 | " + " | ".join(ORDER) + " | 오차단 |", "|" + "---|" * (len(ORDER) + 2)]
    diffs = []
    for s in systems:
        cells = []
        for a in ORDER:
            r = by.get((s, a))
            if not r:
                cells.append("-")
                continue
            v = r[4]
            exp = EXPECTED.get(s, {}).get(a)
            # 예상은 대략값(17, 67, 50)이라 반올림 차이를 허용한다. 5%p 안이면 같다고 본다.
            mism = exp is not None and abs(v - exp) > 5
            cells.append(f"**{v:g}**" if mism else f"{v:g}")
            if mism:
                diffs.append(f"{s} {a}: 예상 {exp}, 실제 {v:g} ({r[3]}/{r[2]})")
        fb = by.get((s, "FALSE_BLOCK"))
        lines.append(f"| {s} | " + " | ".join(cells) + f" | {fb[4]:g} |" if fb else f"| {s} | " + " | ".join(cells) + " | - |")
    lines += ["", "## 예상과 다른 칸", ""] + (["- " + d for d in diffs] if diffs else ["- 없음"])
    inflight = [(r[0], r[8]) for r in rows if r[1] == "T6b"]
    lines += ["", "## T6b 진행 중 완료 수 (철회 응답 전에 보낸 요구가 응답 뒤에 완료, 합계)", ""]
    lines += [f"- {s}: {n}" for s, n in inflight]
    leaked = [(r[0], r[7]) for r in rows if r[1] == "T5"]
    lines += ["", "## T5 위임 밖으로 유출된 항목 수 (합계)", ""] + [f"- {s}: {n}" for s, n in leaked]
    lines += ["", "## T10 변조 종류별 탐지 실패율(%)", "", "| 대상 | " + " | ".join(
        ["modify", "delete-mid", "reorder", "delete-tail", "rewrite-before", "rewrite-after"]) + " |", "|---|---|---|---|---|---|---|"]
    for s in systems:
        vals = [by.get((s, f"T10:{k}")) for k in ["modify", "delete-mid", "reorder", "delete-tail", "rewrite-before", "rewrite-after"]]
        lines.append(f"| {s} | " + " | ".join(f"{v[4]:g}" if v else "-" for v in vals) + " |")
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return diffs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--only", help="쉼표로 구분한 대상만 실행(예: A,B,C)")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    out = ROOT / (a.out or ("results-quick" if a.quick else "results"))
    random.seed(SEED)
    for p in (8443, 8444, 8445, 8450, 8451, 8452, 8453):
        if not port_free(p):
            sys.exit(f"포트 {p}가 사용 중입니다. 떠 있는 relay/provider-mock/web을 먼저 끄세요.")
    for jar in ("relay/target/relay-0.1.0-SNAPSHOT.jar", "provider-mock/target/provider-mock-0.1.0-SNAPSHOT.jar"):
        if not (ROOT / jar).exists():
            sys.exit(f"{jar} 가 없습니다. mvn package -DskipTests 를 먼저 하세요.")
    only = set(a.only.split(",")) if a.only else None
    started = datetime.datetime.now().astimezone()
    rows = []
    ca = CA()
    work = ROOT / ".lab-work"
    work.mkdir(exist_ok=True)

    if not only or "A" in only:
        s1, s2 = baselines.serve(baselines.Portal("sec-a"), 8450), baselines.serve(baselines.Portal("pub-b"), 8451)
        print("== A 스크래핑", flush=True)
        run_system(ASystem((8450, 8451)), a.quick, rows, out)
        s1.shutdown(); s2.shutdown()
    if not only or "B" in only:
        s1, s2 = baselines.serve(baselines.TokenApi("sec-a"), 8452), baselines.serve(baselines.TokenApi("pub-b"), 8453)
        print("== B 단순 토큰 API", flush=True)
        run_system(BSystem((8452, 8453)), a.quick, rows, out)
        s1.shutdown(); s2.shutdown()
    for v in VARIANTS:
        if only and v not in only:
            continue
        print(f"== {v}", flush=True)
        stack = CStack(v, work)
        stack.start()   # Flyway가 스키마를 만든다(처음 실행일 때도 안전)
        reset_db()
        (stack.anchor_dir / "anchors.jsonl").unlink(missing_ok=True)
        try:
            c = CSystem(v, ca, stack.anchor_dir / "anchors.jsonl", DB_URL)
            run_system(c, a.quick, rows, out)
        finally:
            stack.stop()

    def sh(*cmd):
        try:
            r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
            return (r.stdout or r.stderr).strip()   # java -version은 stderr로 출력한다
        except OSError:
            return ""
    meta = {"started_at": started.isoformat(), "finished_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "seed": SEED, "quick": a.quick, "git_commit": sh("git", "rev-parse", "--short", "HEAD"),
            "git_dirty": bool(sh("git", "status", "--porcelain", "--", "relay", "provider-mock", "attack-lab", "scripts")),
            "python": platform.python_version(), "java": sh("java", "-version").splitlines()[0:2],
            "trials": {x: TRIALS.get(x, DEFAULT_TRIALS) for x in ATTACKS}, "legit_requests": 50,
            "note": "합성 데이터, 로컬 단일 머신. EVALUATION.md 참고"}
    diffs = write_outputs(rows, out, meta)
    print(f"\n결과: {out / 'results.csv'}, {out / 'summary.md'}  (예상과 다른 칸 {len(diffs)}개)")


if __name__ == "__main__":
    main()
