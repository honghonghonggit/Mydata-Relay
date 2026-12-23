# Mydata-Relay 작업 규칙

작업 전에 docs/PLAN.md(기준 문서)와 docs/PROJECT_BRIEF.md를 먼저 읽는다. 결정이 바뀌면 PLAN.md 해당 절을 고치고 변경 기록에 한 줄 남긴다.

## 규칙
- 한국어로 답한다. 요청한 범위만 하고 수정은 최소로 한다.
- 브랜치를 만들지 않고 main에서 바로 작업하고 적당한 시점에 커밋·푸시한다.
- 커밋과 PR에 Claude를 공동 작성자로 남기지 않는다.
- 인증서 개인키, .env, 비밀값은 커밋하지 않는다. 개발용 인증서는 스크립트로 만든다.
- 실제 개인정보와 실제 기관 연동은 쓰지 않는다. 모두 합성 데이터.
- 수치는 결과 파일에서 가져오고 손으로 적지 않는다. 실험은 모든 비교 대상에 같은 조건을 적용한다.
- "법이 중계를 의무화했다"고 쓰지 않는다. 공식 마이데이터 규격과 호환된다고 쓰지 않는다.
- 사용자가 핵심 코드를 직접 설명할 수 있어야 한다. 토큰 검증, 철회 동시성, 감사 로그는 코드에 이유 주석을 남긴다.
- 실행 명령은 Windows 기준으로 cd부터 전부 적는다.

## 구조
- relay/: Spring Boot 4.1.x, Java 21, Maven, JdbcClient. 중계 서버(8443, mTLS).
- provider-mock/: 가상 기관(8444, PROVIDER_ID로 sec-a/pub-b 선택).
- agent-mock/agent.py: 가상 대리인(Python, cryptography 필요). mTLS 접속 + 본문 서명
- web/: 정보주체 화면(Vite, TypeScript, jose). 브라우저에서 키 생성과 복호화
- .devcontainer/: GitHub Codespaces 설정. 같은 컨테이너를 .github/workflows/codespaces.yml이 만들어 확인함
- scripts/: gen-dev-certs.sh(개발 인증서), demo.sh(Codespaces 준비·실행), e2e.cjs(화면 포함 전체 흐름 점검, 서비스가 떠 있어야 하고 개발 DB를 비움)
- attack-lab/: run.py(공격 비교), bench.py(부하), concurrency.py(철회 동시성), faults.py(기관 장애). 서버를 따로 띄우고 DB relay_lab_N을 써서 개발용 서버·DB와 섞이지 않음. bench는 다른 작업 없이 혼자 돌릴 것. 결과는 results/, 문서는 scripts/make-results-doc.py가 docs/RESULTS.md 생성
- docker-compose.yml: PostgreSQL

## 명령 (Windows)
cd C:\포트폴리오\Mydata-Relay\relay
mvn test   (relay와 provider-mock 각각. relay 테스트는 PostgreSQL과 certs/가 필요하고 DB가 없으면 DB 테스트는 건너뜀)
