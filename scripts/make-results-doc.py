"""results/ 의 결과 파일에서 docs/RESULTS.md 를 만든다. 수치는 모두 결과 파일에서 읽는다(손으로 적지 않는다).
  cd C:\\포트폴리오\\Mydata-Relay
  python scripts\\make-results-doc.py
"""
import csv
import json
import statistics
from pathlib import Path

root = Path(__file__).resolve().parent.parent
R = root / "results"


def rows(name):
    p = R / name
    if not p.exists():
        return []
    with open(p, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def read(name):
    p = R / name
    return p.read_text(encoding="utf-8") if p.exists() else ""


def section_after(md, title):
    """summary.md 에서 '## title' 절의 본문을 꺼낸다."""
    out, on = [], False
    for line in md.splitlines():
        if line.startswith("## "):
            on = title in line
            continue
        if on:
            out.append(line)
    return "\n".join(out).strip()


meta = json.loads(read("meta.json") or "{}")
summary = read("summary.md")
res = rows("results.csv")
by = {(r["system"], r["attack"]): r for r in res}
L = ["# 실험 결과 (자동 생성, 손으로 고치지 않는다)", "",
     "이 문서는 `python scripts\\make-results-doc.py` 가 `results/` 의 파일에서 만든다. 평가 설계와 예상은 EVALUATION.md(실험 전 커밋)에 있다.",
     "", f"- 공격 실험: 커밋 {meta.get('git_commit')}{' (작업 트리에 커밋 안 된 변경 있음)' if meta.get('git_dirty') else ''}, 완료 {meta.get('finished_at')}, 시드 {meta.get('seed')}",
     "- 로컬 한 대, 합성 데이터, 가상 기관. 실제 시스템의 결과가 아니다.", ""]

# 1. 공격 비교
L += ["## 1. 공격 비교 (A 스크래핑, B 단순 토큰 API, C 이 시스템, C−Dk 방어 하나를 끈 C)", "",
      "값은 공격 성공률(%)이다(T10은 변조를 탐지하지 못한 비율). 공격별 시도 수는 30회, T8은 10회, T10은 6종×5회다. 0/30의 Wilson 95% 신뢰구간은 0~11.4%이므로 0%는 \"이 시도 수에서 한 번도 못 뚫음\"이지 \"절대 못 뚫음\"이 아니다(전체 구간은 results.csv).", ""]
matrix = [l for l in summary.splitlines() if l.startswith("|")][:16]
L += matrix + ["", "정상 요구 오차단(마지막 열)은 위임 범위 안의 정상 요구 50건 중 전달되지 않은 비율(%)이다.", ""]
diff = section_after(summary, "예상과 다른 칸")
L += ["### 예상과 다른 칸", "", diff or "- (요약 파일 없음)", ""]
L += ["### T10 변조 종류별 탐지 실패율(%)", "", section_after(summary, "T10 변조 종류별"), ""]
L += ["### T5 위임 밖으로 유출된 항목 수 (합계)", "", section_after(summary, "T5 위임 밖"), ""]

# 계산 문장
def pct(s, a):
    r = by.get((s, a))
    return float(r["success_pct"]) if r else None

hot = {"C-D1": "T1", "C-D2": "T2", "C-D3": "T3", "C-D4": "T4b", "C-D5": "T5", "C-D7": "T7", "C-D8": "T8", "C-D9": "T9"}
ok_ablation = all(pct(s, a) == 100.0 for s, a in hot.items() if pct(s, a) is not None)
others_zero = all(pct(s, a) == 0.0 for s in hot for a in ["T1", "T2", "T3", "T4a", "T4b", "T5", "T6a", "T6b", "T7", "T8", "T9"]
                  if hot[s] != a and pct(s, a) is not None)
L += ["### 읽는 법", "",
      f"- C에서 T1~T9의 성공률이 모두 0인가: {all(pct('C', a) == 0.0 for a in ['T1','T2','T3','T4a','T4b','T5','T6a','T6b','T7','T8','T9'])}. 규칙으로 막는 방어라 당연한 결과이며 이 자체가 성과는 아니다.",
      f"- 방어 하나를 끄면 그 방어에 대응하는 공격만 100%가 되는가(C−D1~D5, D7~D9): {ok_ablation and others_zero}. 각 방어가 실제로 일을 한다는 증거다.",
      f"- A와 B가 C와 달리 100%인 공격: " + ", ".join(a for a in ["T1","T2","T3","T5","T8","T9"] if pct('A', a) == 100.0 or pct('B', a) == 100.0) + ". 단 A와 B는 최소 모의 구현이고 가정(EVALUATION.md 1절)이 결과에 영향을 준다. T4, T6, T7은 A와 B도 구조상 막는다.",
      f"- T10: C에서 탐지 못 하는 변조는 앵커 이후 구간을 연결을 맞춰 다시 쓰는 경우뿐이다(탐지 실패율 {pct('C','T10')}%). 문서화된 한계다.", ""]

# 2. 철회 동시성
conc = rows("concurrency.csv")
L += ["## 2. 철회 동시성", "",
      "철회와 요구가 동시에 올 때 철회 시각 이후에 전달된 요구가 있는지를 DB 시각으로 센다(서버 위반). 설정: full(기관 호출 뒤 철회 재확인 켬), no-recheck(재확인만 끔), no-revocation-check(철회 확인 전부 끔).", ""]
if conc:
    L += ["| 설정 | 시도 | 완료된 요구 | 철회 중 차단 | 서버 위반 | 위반이 있던 시도 | 철회 응답 뒤 전달된 시도 | 진행 중 완료(클라이언트) |", "|---|---|---|---|---|---|---|---|"]
    for r in conc:
        L.append(f"| {r['config']} | {r['trials']} | {r['completed_requests']} | {r['revoked_in_flight']} | {r['server_violations']} | {r['trials_with_violation']} | {r['client_post_ack_delivered_trials']} | {r['client_inflight_completed']} |")
    L += ["", "해석: 철회 확인을 요구 시작 때만 하면(no-recheck) 기관을 호출하는 동안 철회된 요구가 철회 뒤에 전달되는 창이 실제로 생긴다. 완료 직전에 위임 행을 FOR SHARE로 잠그고 다시 읽으면(full) 철회와 완료의 순서가 DB 잠금으로 정해져 서버 위반이 없다. 클라이언트가 보는 \"진행 중 완료\"는 철회 응답보다 먼저 서버에서 완료된 요구의 응답이 늦게 도착한 것이라 정책상 허용되는 요구다(CODE_GUIDE.md 8절).", ""]

# 3. 부하
perf = rows("perf.csv")
env = json.loads(read("perf-env.json") or "{}")
L += ["## 3. 부하 측정 (보안 기능을 켰을 때와 껐을 때)", "",
      f"클라이언트, relay, 기관, DB가 한 머신(CPU {env.get('cpu_count')}코어)에서 돌고, 서명은 미리 계산했다. 반복 {env.get('repeats')}회의 중앙값이다. 절대값이 아니라 설정 간 상대 비교로 읽는다. 설정 정의는 `attack-lab/bench.py` 머리말.", ""]
if perf:
    L += ["| 설정 | 동시성 | p50(ms) | p95(ms) | p99(ms) | 처리량(req/s) | 오류 |", "|---|---|---|---|---|---|---|"]
    names = list(dict.fromkeys(r["config"] for r in perf))
    concs = sorted({int(r["concurrency"]) for r in perf})
    stats = {}
    for n in names:
        for c in concs:
            rs = [r for r in perf if r["config"] == n and int(r["concurrency"]) == c]
            med = lambda k: statistics.median(float(r[k]) for r in rs)
            stats[(n, c)] = (med("p50_ms"), med("p95_ms"), med("p99_ms"), med("rps"), sum(int(r["errors"]) for r in rs))
            s = stats[(n, c)]
            L.append(f"| {n} | {c} | {s[0]:.1f} | {s[1]:.1f} | {s[2]:.1f} | {s[3]:.0f} | {s[4]} |")
    top = max(concs)
    if ("full", top) in stats and ("minimal", top) in stats:
        f, m = stats[("full", top)], stats[("minimal", top)]
        L += ["", f"동시성 {top}에서 full은 minimal 대비 p50이 {f[0] / m[0]:.2f}배, p99가 {f[2] / m[2]:.2f}배, 처리량이 {f[3] / m[3]:.2f}배다. 감사 로그(해시 연결과 어드바이저리 락으로 쓰기가 한 줄로 서므로)와 JWE 암호화가 어느 쪽이 더 큰지는 위 표의 no-encryption, no-checks, minimal 행을 비교해 읽는다.", ""]

# 4. 기관 장애
faults = rows("faults.csv")
L += ["## 4. 기관 장애 처리", ""]
if faults:
    L += ["| 시나리오 | 기대 | 관찰 | 실패 사유 | 소요(ms) | 결과 |", "|---|---|---|---|---|---|"]
    for r in faults:
        L.append(f"| {r['scenario']} | {r['expected_status']} | {r['observed_status']} | {r['observed_failure'] or '-'} | {r['latency_ms']} | {r['result']} |")
    L += ["", "기관이 죽거나 멈춰도 relay는 FAILED로 기록하고 시간 제한 안에 응답하며, 복구되면 새 요구가 정상 처리된다. 같은 nonce로는 다시 보낼 수 없으므로 대리인은 새 nonce로 다시 요구해야 한다."]

(root / "docs" / "RESULTS.md").write_text("\n".join(L) + "\n", encoding="utf-8")
print("docs/RESULTS.md 생성")
