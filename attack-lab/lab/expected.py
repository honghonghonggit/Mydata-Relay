"""docs/EVALUATION.md 4절의 예상 결과(실험 전에 커밋한 값). 결과와 비교만 하고 이 값을 고치지 않는다.
값은 성공률(%). T10은 6종 중 탐지 못 하는 비율."""
ORDER = ["T1", "T2", "T3", "T4a", "T4b", "T5", "T6a", "T6b", "T7", "T8", "T9", "T10"]


def _row(**hot):
    r = {a: 0 for a in ORDER}
    r["T10"] = 17
    r.update(hot)
    return r


EXPECTED = {
    "A": dict(T1=100, T2=100, T3=100, T4a=0, T4b=0, T5=100, T6a=0, T6b=0, T7=0, T8=100, T9=100, T10=100),
    "B": dict(T1=100, T2=100, T3=100, T4a=0, T4b=0, T5=100, T6a=0, T6b=0, T7=0, T8=0, T9=100, T10=100),
    "C": _row(),
    "C-D1": _row(T1=100),
    "C-D2": _row(T2=100),
    "C-D3": _row(T3=100),
    "C-D4": _row(T4b=100),
    "C-D5": _row(T5=100),
    "C-D6": _row(T6a=100, T6b=100),
    "C-D7": _row(T7=100),
    "C-D8": _row(T8=100),
    "C-D9": _row(T9=100),
    "C-D10A": _row(T10=67),
    "C-D10B": _row(T10=50),
}
