# Mydata-Relay

본인전송요구권을 대리인이 대신 행사할 때, 중계 서버가 위임·요구 범위를 검증하고 내용은 정보주체만 복호화할 수 있게 하는 교육·포트폴리오용 프로젝트입니다.

- 합성 데이터와 가상 기관만 사용합니다. 실제 개인정보와 실제 기관 연동은 없습니다.
- 코스콤 및 실제 마이데이터 시스템과 무관하며, 공식 규격과 호환되지 않습니다.
- 진행 중입니다. 계획은 docs/PLAN.md, 요약은 docs/PROJECT_BRIEF.md를 보세요.

## 실행 (개발 중)
cd C:\포트폴리오\Mydata-Relay
docker compose up -d db
cd relay
mvn test
