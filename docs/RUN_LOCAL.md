# 로컬에서 실행하기 (Windows)

설치 없이 보려면 README의 GitHub Codespaces 방법이 더 간단합니다. 아래 순서는 리눅스와 GitHub Actions에서 확인한 명령을 Windows용으로 옮긴 것이며, Windows에서 처음부터 끝까지 실행해 보는 확인은 아직 하지 않았습니다.
폴더 경로 `C:\포트폴리오\Mydata-Relay`는 내려받은 위치에 맞게 바꾸세요.

## 준비와 실행
준비물: JDK 21, Maven, Node.js 22, Python 3.11 이상, PostgreSQL 16 이상(또는 Docker), Git Bash(openssl 포함).
명령은 모두 cmd나 PowerShell에서 폴더 이동부터 적었습니다. 인증서 생성만 Git Bash를 씁니다.

1. 의존성 설치
```
cd C:\포트폴리오\Mydata-Relay
python -m pip install -r attack-lab\requirements.txt
cd C:\포트폴리오\Mydata-Relay\web
npm ci
```
2. DB 준비 (Docker가 있으면)
```
cd C:\포트폴리오\Mydata-Relay
docker compose up -d db
```
Docker가 없으면 PostgreSQL에 사용자 relay, 비밀번호 relay, 데이터베이스 relay(UTF8)를 만드세요.
3. 개발용 인증서 만들기 (Git Bash)
```
cd /c/포트폴리오/Mydata-Relay
./scripts/gen-dev-certs.sh
```
4. 빌드
```
cd C:\포트폴리오\Mydata-Relay\relay
mvn package -DskipTests
cd C:\포트폴리오\Mydata-Relay\provider-mock
mvn package -DskipTests
```
5. 서버 띄우기 (cmd 터미널 4개. PowerShell에서는 `set A=B` 대신 `$env:A="B"`)
```
cd C:\포트폴리오\Mydata-Relay\relay
java -jar target\relay-0.1.0-SNAPSHOT.jar
```
```
cd C:\포트폴리오\Mydata-Relay\provider-mock
java -jar target\provider-mock-0.1.0-SNAPSHOT.jar
```
```
cd C:\포트폴리오\Mydata-Relay\provider-mock
set PROVIDER_ID=pub-b
set PROVIDER_PORT=8445
java -jar target\provider-mock-0.1.0-SNAPSHOT.jar
```
```
cd C:\포트폴리오\Mydata-Relay\web
npm run dev
```
6. 화면은 http://localhost:5173 입니다. 흐름:
   1. "정보주체 생성 + 키 등록"을 누릅니다.
   2. 대리인을 등록합니다(아래 명령).
   3. 화면에서 기관을 가상증권(sec-a)으로 바꾸고 거래내역을 뺀 채 위임을 만듭니다. 위임 id는 3번 칸에 나옵니다.
   4. 대리인이 요구를 보냅니다(아래 명령). 응답 JSON 전체를 화면 5번의 노란 칸에 붙여 넣고 복호화합니다.
   5. 위임을 철회한 뒤 같은 요구를 다시 보내면 거절됩니다.
```
cd C:\포트폴리오\Mydata-Relay
python agent-mock\agent.py register --agreements sec-a:balance:60,sec-a:holdings:60,sec-a:profile:60
python agent-mock\agent.py request --delegation <위임 id> --provider sec-a --fields balance,holdings
```

## 점검과 실험
```
cd C:\포트폴리오\Mydata-Relay\relay
mvn test
cd C:\포트폴리오\Mydata-Relay\provider-mock
mvn test
```
- 전체 흐름 점검(서버와 web을 띄운 상태, Playwright와 psql 필요. 개발 DB를 비우므로 주의. Git Bash나 Linux에서 실행): `node scripts\e2e.cjs`
- 공격 비교 실험(개발용 서버와 DB는 건드리지 않음, 4코어에서 5분 안팎): `python attack-lab\run.py` → `results\results.csv`, `results\summary.md`
- 부하 측정: `python attack-lab\bench.py`, 철회 동시성: `python attack-lab\concurrency.py`, 기관 장애: `python attack-lab\faults.py`
- 결과 문서 다시 만들기: `python scripts\make-results-doc.py`
- 화면의 공격 결과표 갱신: `python scripts\publish-results.py`
