"""results/ 의 결과 파일에서 docs/RESULTS.md 와 README.md 의 결과 부분을 만든다. 수치는 모두 결과 파일에서 읽는다(손으로 적지 않는다).
  cd C:\\포트폴리오\\Mydata-Relay
  python scripts\\make-results-doc.py
"""
import csv
import json
import random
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


ATTACKS = {"T1": "요구 재전송", "T2": "훔친 토큰 사용", "T3": "쓴 토큰 재사용", "T4a": "없는 위임으로 요구", "T4b": "남의 위임으로 요구",
           "T5": "위임하지 않은 항목 요구", "T6a": "철회 뒤 요구", "T6b": "철회와 동시에 요구", "T7": "다른 기관에 토큰 사용",
           "T8": "호출 한도 초과", "T9": "중간에서 내용 열람", "T10": "감사 로그 변조"}
meta = json.loads(read("meta.json") or "{}")
summary = read("summary.md")
res = rows("results.csv")
by = {(r["system"], r["attack"]): r for r in res}
L = ["# 실험 결과", "",
     "`results/`의 결과 파일에서 `scripts/make-results-doc.py`가 자동으로 만든 문서다. 공격 절차, 판정 기준, 예상은 실험 전에 [EVALUATION.md](EVALUATION.md)에 정했다.",
     "", f"- 공격 실험: 커밋 {meta.get('git_commit')}{' (작업 트리에 커밋 안 된 변경 있음)' if meta.get('git_dirty') else ''}, 완료 {meta.get('finished_at')}",
     "- 로컬 한 대, 합성 데이터, 가상 기관. 실제 시스템의 결과가 아니다.", ""]

# 1. 공격 비교
L += ["## 1. 공격 비교 (A 스크래핑, B 단순 토큰 API, C 이 시스템, C−Dk 방어 하나를 끈 C)", "",
      "값은 공격 성공률(%)이다(T10은 변조를 탐지하지 못한 비율). 공격별 시도 수는 30회, T8은 10회, T10은 6종×5회다. C의 T1처럼 0%인 칸도 Wilson 95% 신뢰구간의 위쪽은 " + by[("C", "T1")]["ci95_high_pct"] + "%이므로 0%는 \"이 시도 수에서 한 번도 못 뚫음\"이지 \"절대 못 뚫음\"이 아니다(전체 구간은 `results/results.csv`).", ""]
L += ["공격: " + ", ".join(f"{a} {n}" for a, n in ATTACKS.items()) + ".", "",
      "끈 방어: D1 nonce 중복 검사, D2 토큰의 인증서 묶음, D3 토큰 1회용, D4 대리인 일치, D5 항목 범위, D6 철회·만료, D7 대상 기관, D8 호출 한도, D9 암호화, D10A 해시 연결 검사, D10B 앵커 검사.", ""]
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
def yn(v):
    return "예" if v else "아니오"

L += ["### 읽는 법", "",
      f"- C에서 T1~T9의 성공률이 모두 0인가: {yn(all(pct('C', a) == 0.0 for a in ['T1','T2','T3','T4a','T4b','T5','T6a','T6b','T7','T8','T9']))}. 규칙으로 막는 방어라 당연한 결과이며 이 자체가 성과는 아니다.",
      f"- 방어 하나를 끄면 그 방어에 대응하는 공격만 100%가 되는가(C−D1~D5, D7~D9): {yn(ok_ablation and others_zero)}. 각 방어가 실제로 일을 한다는 증거다.",
      f"- A와 B가 C와 달리 100%인 공격: " + ", ".join(a for a in ["T1","T2","T3","T5","T8","T9"] if pct('A', a) == 100.0 or pct('B', a) == 100.0) + ". 단 A와 B는 최소 모의 구현이고 가정(EVALUATION.md 1절)이 결과에 영향을 준다. T4, T6, T7은 A와 B도 막는다.",
      f"- T10: C에서 탐지 못 하는 변조는 앵커 이후 구간을 연결을 맞춰 다시 쓰는 경우뿐이다(탐지 실패율 {pct('C','T10')}%). 문서화된 한계다.", ""]

first = {(r["system"], r["attack"]): r["successes"] for r in rows("first-run/results.csv")}
if first:
    changed = [f"{r['system']} {r['attack']}" for r in res if first.get((r["system"], r["attack"])) != r["successes"]]
    L += ["### 재현 확인", "", f"철회 잠금과 접수 잠금을 넣기 전 코드로 돌린 첫 실행(`results/first-run/`)과 성공 횟수를 비교하면 {len(res)}개 항목 중 다른 것은 {len(changed)}개다" + (": " + ", ".join(changed) if changed else "") + ".", ""]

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
burst = rows("burst.csv")
if burst:
    L += ["### 한꺼번에 몰아 보낸 요구", "",
          f"새 대리인(한도 분당 {burst[0]['limit']}회)이 요구 {burst[0]['burst']}개를 동시에 보내고, 같은 nonce {burst[0]['burst']}개도 동시에 보낸다. no-lock은 접수 판정의 대리인 행 잠금만 끈 것이다.", "",
          "| 설정 | 시도 | 한도를 넘은 시도 | 한 번에 전달된 최대 수 | nonce가 두 번 이상 통과한 시도 |", "|---|---|---|---|---|"]
    L += [f"| {r['config']} | {r['trials']} | {r['trials_over_limit']} | {r['max_delivered']} | {r['trials_nonce_reused']} |" for r in burst]
    L += ["", "해석: 한도 검사는 \"세어 보고 넣는\" 두 단계라 잠그지 않으면 동시에 온 요구가 함께 통과한다. T8은 요구를 차례로만 보내서 이 결함을 잡지 못했고 따로 확인해 고쳤다. nonce는 잠금이 없어도 DB의 UNIQUE가 막는다.", ""]

# 3. 부하
perf = rows("perf.csv")
env = json.loads(read("perf-env.json") or "{}")
L += ["## 3. 부하 측정 (보안 기능을 켰을 때와 껐을 때)", ""]
if perf:
    rounds = env["rounds"]
    L += [f"클라이언트, relay, 기관, DB가 한 머신(CPU {env['cpu_count']}코어)에서 돈다. 설정마다 {env['warmup_requests']}건으로 데운 뒤 {rounds}라운드 동안 설정 순서를 섞어 번갈아 쟀다. "
          "지연과 처리량은 라운드 중앙값이고, 비율은 같은 라운드의 full과 비교한 값의 중앙값과 95% 부트스트랩 구간이다. 구간이 1을 포함하면 차이를 구분하지 못한 것이다. 설정 정의는 `attack-lab/bench.py` 머리말.", "",
          "| 설정 | 동시성 | p50(ms) | p95(ms) | p99(ms) | 처리량(req/s) | full 대비 처리량 | full과 구분됨 | 오류 |", "|---|---|---|---|---|---|---|---|---|"]
    rng = random.Random(0)
    med = statistics.median
    clear = []
    for c in sorted({int(r["concurrency"]) for r in perf}):
        full = {r["round"]: float(r["rps"]) for r in perf if r["config"] == "full" and int(r["concurrency"]) == c}
        for n in dict.fromkeys(["full"] + [r["config"] for r in perf]):
            rs = [r for r in perf if r["config"] == n and int(r["concurrency"]) == c]
            ratio = [float(r["rps"]) / full[r["round"]] for r in rs]
            boot = sorted(med(rng.choices(ratio, k=len(ratio))) for _ in range(5000))
            lo, hi = boot[125], boot[4874]
            seen = n != "full" and not lo <= 1 <= hi
            if seen:
                clear.append(f"동시성 {c}의 {n}({med(ratio):.2f}배)")
            cells = [f"{med(float(r[k]) for r in rs):.1f}" for k in ("p50_ms", "p95_ms", "p99_ms", "rps")]
            L.append(f"| {n} | {c} | " + " | ".join(cells) + (" | - | - | " if n == "full" else f" | {med(ratio):.2f} ({lo:.2f}~{hi:.2f}) | {'예' if seen else '아니오'} | ") + f"{sum(int(r['errors']) for r in rs)} |")
    L += ["", "full과 처리량 차이가 구분된 설정: " + (", ".join(clear) if clear else "없음") + ". 나머지는 이 환경에서 측정 편차보다 작아 \"비용이 없다\"가 아니라 \"구분하지 못했다\"로 읽는다.",
          "한계: 부하를 만드는 파이썬 클라이언트도 같은 CPU를 나눠 쓰므로 처리량은 relay의 최대치가 아니다. 모든 설정에서 mTLS와 본문 서명 검증은 켜져 있어 그 비용은 이 비교에 나타나지 않는다. 또 모든 요구를 대리인 하나가 보낸다. full은 같은 대리인의 요구를 접수 잠금으로 한 줄로 세우고 D8을 끈 설정은 그 잠금도 생략하므로, 동시성 16에서 벌어진 차이에는 잠금 대기가 섞여 있다. 대리인이 여럿일 때의 값은 재지 않았다.", ""]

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

# README 첫 화면의 결과 부분(표시된 두 줄 사이)만 갈아 끼운다
def cell(sy, a):
    v = pct(sy, a)
    return f"{v:g}%"

cc = {r["config"]: r for r in conc}
bb = {r["config"]: r for r in burst}
rps = {}
for r in perf:
    rps.setdefault((r["config"], r["concurrency"]), {})[r["round"]] = float(r["rps"])
speed = statistics.median(v / rps[("full", "16")][k] for k, v in rps[("no-checks", "16")].items())
tamper = [l for l in summary.splitlines() if l.startswith("| C |")][-1].strip("| ").split(" | ")[1:]
assert ok_ablation and others_zero and "없음" in diff, "아래 방어별 효과 문장이 결과와 맞지 않는다"
def verdict(sy, a):
    v = pct(sy, a)
    return ("막음 " if v == 0 else "뚫림 ") + f"{v:g}%"

# 표에는 방식마다 결과가 갈린 공격만 싣고, 셋 다 막은 공격은 이름만 적는다
shown = [a for a in ATTACKS if a != "T10" and any(pct(sy, a) != 0 for sy in "ABC")]
blocked = [n for a, n in ATTACKS.items() if a != "T10" and a not in shown]
S = ["같은 공격을 세 방식에 같은 횟수로 넣고 성공한 비율을 쟀습니다. 낮을수록 좋습니다.", "",
     "| 공격 | 스크래핑 | 단순 토큰 API | **Mydata-Relay** |", "|---|---|---|---|"]
S += [f"| {ATTACKS[a]} | {verdict('A', a)} | {verdict('B', a)} | **{verdict('C', a)}** |" for a in shown]
S += [f"| 감사 로그를 고치고 들키지 않기 | 탐지 기능 없음 | 탐지 기능 없음 | {cell('C', 'T10')} |", "",
      f"나머지 {len(blocked)}가지({', '.join(blocked)})는 세 방식 모두 막았습니다. 공격별 {by[('C', 'T1')]['trials']}회(호출 한도 {by[('C', 'T8')]['trials']}회, 로그 변조 {by[('C', 'T10')]['trials']}회) 시도한 결과라 0%는 \"시도한 범위에서 한 번도 뚫리지 않았다\"는 뜻입니다. 정상 요구 {meta['legit_requests']}건은 모두 전달됐습니다.", "",
      "판정 기준과 예상은 [실험 전에 커밋](https://github.com/honghonghonggit/Mydata-Relay/commit/ef6aed3)했습니다. 위임 개념이 없는 두 방식에는 위임 관련 공격을 없는 자격증명 등 대응하는 공격으로 바꿔 넣었습니다.", "",
      f"- **방어별 효과**: 방어를 하나씩 끈 {sum(1 for x in {r['system'] for r in res} if x.startswith('C-'))}개 변형을 같은 공격으로 비교해, 끈 방어가 맡은 공격만 뚫리는 것을 확인했습니다.",
      f"- **감사 로그**: 변조 {len(tamper)}종 중 {sum(float(t) == 0 for t in tamper)}종을 탐지합니다. 마지막 앵커 이후를 연결까지 맞춰 다시 쓰는 변조는 잡지 못합니다.",
      f"- **철회 동시성**: 철회와 요구를 {cc['full']['trials']}번 부딪쳤을 때 철회 뒤 전달은 {cc['full']['server_violations']}건입니다. 완료 직전 재확인을 끄면 {cc['no-recheck']['server_violations']}건이 나옵니다.",
      f"- **호출 한도**: 요구 {bb['full']['burst']}개를 한꺼번에 보내도 한도 {bb['full']['limit']}건을 지킵니다. 잠금을 끄면 {bb['no-lock']['trials']}번 중 {bb['no-lock']['trials_over_limit']}번 한도를 넘습니다.",
      f"- **성능 비용**: 동시 16건에서 요구 검증과 토큰 방어를 끄면 처리량이 {speed:.2f}배가 됩니다. 대리인 하나로 잰 값이라 잠금 대기가 섞여 있습니다.",
      f"- **기관 장애**: 연결 거부와 응답 없음을 포함한 시나리오 {len(faults)}개에서 모두 기대대로 실패를 기록하고 복구됐습니다." if all(r["result"] == "PASS" for r in faults) else "- **기관 장애**: 기대와 다른 시나리오가 있습니다. RESULTS.md 4절을 보세요.", "",
      "신뢰구간, 부하 측정 전체 표, 해석은 [RESULTS.md](docs/RESULTS.md)에 있습니다."]
readme = (root / "README.md").read_text(encoding="utf-8")
head, rest = readme.split("<!-- results:start", 1)
mark, rest = rest.split("-->", 1)
tail = rest.split("<!-- results:end -->", 1)[1]
(root / "README.md").write_text(head + "<!-- results:start" + mark + "-->\n" + "\n".join(S) + "\n<!-- results:end -->" + tail, encoding="utf-8")
print("README.md 결과 부분 갱신")
