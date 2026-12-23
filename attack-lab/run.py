"""3단계 평가 자동화. 명령 하나로 results/ 에 결과 CSV와 요약을 다시 만든다.

  cd C:\\포트폴리오\\Mydata-Relay
  python -m pip install -r attack-lab/requirements.txt
  python attack-lab/run.py            # 전체(4코어에서 5분 안팎)
  python attack-lab/run.py --quick    # 시도 수를 줄인 점검용(결과 파일은 results-quick/)

전제: certs/ 생성됨(scripts/gen-dev-certs.sh), PostgreSQL 실행 중, relay와 provider-mock jar 빌드됨
(mvn -f relay/pom.xml package -DskipTests, mvn -f provider-mock/pom.xml package -DskipTests).
대상을 3개씩 동시에 돌린다. 포트 18443~18465와 8450~8453, DB relay_lab_0~2를 따로 쓰므로
개발용 서버와 DB(relay)는 건드리지 않는다.
"""
import argparse
import csv
import datetime
import json
import multiprocessing
import platform
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab import baselines  # noqa: E402
from lab.common import CA, ROOT, wilson  # noqa: E402
from lab.expected import EXPECTED, ORDER  # noqa: E402
from lab.stack import Stack, port_free, preflight  # noqa: E402
from lab.systems import ASystem, BSystem, ATTACKS  # noqa: E402

RELAY_SIDE = {"D1", "D4", "D5", "D6", "D8", "D10A", "D10B"}
PROVIDER_SIDE = {"D2", "D3", "D7", "D9"}
VARIANTS = ["C"] + [f"C-D{x}" for x in ["1", "2", "3", "4", "5", "6", "7", "8", "9", "10A", "10B"]]
TRIALS = {"T8": 10, "T10": 30}
DEFAULT_TRIALS = 30


def switches(variant):
    """'C-D3' → (relay 쪽에서 끌 방어, 기관 쪽에서 끌 방어)"""
    d = "D" + variant.split("-D")[1] if "-D" in variant else ""
    return (d if d in RELAY_SIDE else "", d if d in PROVIDER_SIDE else "")


def run_target(target, quick, slots):
    """대상 하나를 끝까지 돌린다(별도 프로세스). 빈 슬롯을 받아 쓰고 돌려준다."""
    rows = []
    if target in ("A", "B"):
        app, cls, base = (baselines.Portal, ASystem, 8450) if target == "A" else (baselines.TokenApi, BSystem, 8452)
        servers = [baselines.serve(app(p), base + i) for i, p in enumerate(("sec-a", "pub-b"))]
        run_system(cls((base, base + 1)), quick, rows)
        for s in servers:
            s.shutdown()
        return rows
    slot = slots.get()
    try:
        relay_off, prov_off = switches(target)
        with Stack(target, relay_off, prov_off, slot) as st:
            run_system(st.system(CA()), quick, rows)
    finally:
        slots.put(slot)
    return rows


def run_system(system, quick, rows):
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
             f"실행 시각 {meta['finished_at']}. 값은 공격 성공률(%), T10은 탐지 실패율(%).",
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
    ap.add_argument("--jobs", type=int, default=3, help="동시에 돌릴 대상 수(대상마다 서버 3개와 DB 1개)")
    a = ap.parse_args()
    out = ROOT / (a.out or ("results-quick" if a.quick else "results"))
    only = a.only.split(",") if a.only else None
    targets = [t for t in ["A", "B"] + VARIANTS if not only or t in only]
    preflight(range(a.jobs))
    for p in range(8450, 8454):
        if not port_free(p):
            sys.exit(f"포트 {p}가 사용 중입니다.")
    started = datetime.datetime.now().astimezone()
    with multiprocessing.Manager() as m, ProcessPoolExecutor(a.jobs) as pool:
        slots = m.Queue()
        for i in range(a.jobs):
            slots.put(i)
        futures = [pool.submit(run_target, t, a.quick, slots) for t in targets]
        rows = [r for f in futures for r in f.result()]   # 출력 순서는 대상 순서 그대로

    def sh(*cmd):
        try:
            r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
            return (r.stdout or r.stderr).strip()   # java -version은 stderr로 출력한다
        except OSError:
            return ""
    meta = {"started_at": started.isoformat(), "finished_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "jobs": a.jobs, "quick": a.quick, "git_commit": sh("git", "rev-parse", "--short", "HEAD"),
            "git_dirty": bool(sh("git", "status", "--porcelain", "--", "relay", "provider-mock", "attack-lab")),
            "python": platform.python_version(), "java": [x for x in sh("java", "-version").splitlines() if "Picked up" not in x],
            "trials": {x: TRIALS.get(x, DEFAULT_TRIALS) for x in ATTACKS}, "legit_requests": 50,
            "note": "합성 데이터, 로컬 단일 머신. EVALUATION.md 참고"}
    diffs = write_outputs(rows, out, meta)
    print(f"\n결과: {out / 'results.csv'}, {out / 'summary.md'}  (예상과 다른 칸 {len(diffs)}개)")


if __name__ == "__main__":
    main()
