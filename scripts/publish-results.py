"""results/results.csv 를 웹 화면이 읽는 위치(web/public/results.csv)로 복사한다.
  cd C:\포트폴리오\Mydata-Relay
  python scripts\publish-results.py
"""
import shutil
from pathlib import Path

root = Path(__file__).resolve().parent.parent
src = root / "results" / "results.csv"
if not src.exists():
    raise SystemExit("results/results.csv 가 없습니다. 먼저 python attack-lab\\run.py 를 실행하세요.")
shutil.copyfile(src, root / "web" / "public" / "results.csv")
print("복사 완료:", root / "web" / "public" / "results.csv")
