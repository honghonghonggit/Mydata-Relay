# Mydata-Relay

본인전송요구권을 대리인(앱)이 대신 행사할 때, 중계 서버가 위임과 요구 범위를 검증하되 정보 내용은 정보주체만 열 수 있게 하는 교육·포트폴리오용 프로젝트입니다.

**이 프로젝트는 교육·포트폴리오 목적입니다. 모든 데이터는 합성이며 실제 개인정보와 실제 기관 연동이 없습니다. 코스콤 및 실제 마이데이터 시스템과 무관하고, 공식 마이데이터 규격과 호환되지 않습니다.**

## 무엇을 푸나
지금은 대리인 앱이 사용자의 로그인 정보를 받아 기관 홈페이지를 긁어 오는 스크래핑이 많습니다. 이 방식은 대리인이 필요 이상으로 볼 수 있고, 인증정보가 새면 피해가 크고, 누가 무엇을 가져갔는지 증명하기 어렵습니다. 이 프로젝트는 대신 다음을 구현하고, 같은 공격을 스크래핑 방식, 단순 토큰 API, 이 시스템에 똑같이 넣어 어떤 방어가 어떤 공격을 막는지 비교합니다.

- 위임: 목적, 대리인, 기관, 항목(필드 단위), 만료를 정하고 철회는 한 번에 끝납니다.
- 전송요구 검증: 서명, 만료, 중복(nonce), 위임 범위, 사전협의 범위, 호출 한도, 철회.
- 60초 일회용 토큰: 기관 전용, 항목 지정, relay 인증서에 묶음(RFC 8705).
- 내용을 못 보는 중계: 기관이 정보주체 공개키로 암호화(JWE)하고 브라우저에서만 복호화합니다.
- 위변조를 탐지하는 감사 로그: 해시 연결과 DB 밖에 보관하는 서명된 앵커.
- 동시성: 한꺼번에 온 요구와 철회의 순서를 DB 행 잠금으로 정합니다.
- 공격 10종(세부 12개)과 방어를 하나씩 끈 변형 11개의 비교 실험, 부하 측정, 철회 동시성 실험.

## 결과
시연 영상(30초, 전체 흐름 점검을 녹화해 2배 느리게 한 것): [docs/demo.mp4](docs/demo.mp4)

수치는 실험 결과 파일에서 자동으로 만든 문서에 있습니다: [docs/RESULTS.md](docs/RESULTS.md). 평가 설계와 예상(실험 전 커밋)은 [docs/EVALUATION.md](docs/EVALUATION.md), 핵심 코드 설명은 [docs/CODE_GUIDE.md](docs/CODE_GUIDE.md), 한계는 [docs/PROJECT_BRIEF.md](docs/PROJECT_BRIEF.md)에 있습니다.

## 구성
| 폴더 | 역할 |
|---|---|
| relay/ | 중계 서버 (Java 21, Spring Boot 4.1, JdbcClient, Flyway, PostgreSQL) |
| provider-mock/ | 가상 기관 2곳(증권사 sec-a, 공공기관 pub-b). 같은 코드를 포트와 id만 바꿔 띄움 |
| agent-mock/ | 가상 대리인 (Python) |
| web/ | 정보주체 화면 (Vite, TypeScript, WebCrypto, jose) |
| attack-lab/ | 공격 평가, 부하 측정, 철회 동시성, 기관 장애 시나리오 (Python) |
| scripts/ | 개발 인증서 생성, 전체 흐름 점검(e2e) |

## 브라우저에서 실행하기 (GitHub Codespaces, 설치 필요 없음)
GitHub 계정만 있으면 됩니다. 개인 계정의 월 무료 사용량 안에서 돌아갑니다(다 쓰면 결제 수단이 없는 한 과금 없이 멈춤).

1. [Codespace 만들기](https://codespaces.new/honghonghonggit/Mydata-Relay)를 열고 Create codespace를 누릅니다. DB, 인증서, 빌드가 자동으로 준비됩니다. 터미널에 "준비 완료"가 나올 때까지 몇 분 기다립니다.
2. 터미널에서 서버와 화면을 띄웁니다. 대리인 등록까지 자동으로 됩니다.
```
./scripts/demo.sh start
```
3. 아래쪽 포트(PORTS) 탭에서 5173 줄의 지구본 아이콘을 눌러 화면을 엽니다.
4. 화면 1번에서 "정보주체 생성 + 키 등록"을 누릅니다.
5. 화면 2번에서 기관을 **가상증권(sec-a)** 으로 바꾸고 "위임 생성"을 누릅니다. 3번 표에 나온 위임 id를 복사합니다.
6. 터미널에서 대리인으로 요구를 보냅니다. 응답은 암호문이라 대리인은 내용을 볼 수 없습니다.
```
./scripts/demo.sh request <위임 id>
```
7. 응답 JSON 전체를 화면 5번 칸에 붙여 넣고 "복호화"를 누르면 값이 보입니다.
8. 화면 3번에서 "철회"를 누르고 6번 명령을 다시 실행하면 `DELEGATION_REVOKED`로 거절됩니다. "목록 새로고침"을 누르면 4번 내역에 완료와 거절이 남아 있습니다.
9. 다 봤으면 [내 Codespaces](https://github.com/codespaces)에서 삭제합니다. 지우지 않으면 저장 용량 무료분을 계속 씁니다.

## 처음 실행하기 (Windows)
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
   3. 화면에서 기관을 가상증권(sec-a)으로 바꾸고 trades를 뺀 채 위임을 만듭니다. 위임 id는 3번 표에 나옵니다.
   4. 대리인이 요구를 보냅니다(아래 명령). 응답 JSON 전체를 화면 5번 칸에 붙여 넣고 복호화합니다.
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

## 알려진 한계
정보주체 로그인은 가짜(정보주체 id만 사용)입니다. relay가 정보주체 공개키를 바꿔치기하면 막지 못합니다. 감사 로그는 탐지만 하며 마지막 앵커 이후 기록은 보호가 약합니다. 개발용 인증서와 키를 파일로 공유합니다. 단일 머신, 합성 데이터, 가상 기관 기준이며 성능 수치는 상대 비교용입니다. 전체 목록은 docs/PROJECT_BRIEF.md.

## 라이선스
MIT (LICENSE 참고).
