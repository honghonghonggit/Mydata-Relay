# Mydata-Relay 프로젝트 요약

정보주체가 대리인 앱에 전송요구를 위임하면, 중계 서버가 위임 범위를 검증하고 기관에서 정보를 받아 전달하되 중계 서버와 대리인은 내용을 볼 수 없게 하는 교육·포트폴리오용 시스템. 코스콤 및 실제 마이데이터 시스템과 무관하며 합성 데이터만 쓴다. 캡스톤 아닌 개인 프로젝트, 레포는 공개.

## 가상 기관
- sec-a: 가상 증권사 (항목 예: balance, holdings, trades)
- pub-b: 가상 공공기관 (항목 예: income, insurance)

## 위협모델
- 방어 대상 공격: PLAN.md 7절 T1~T10.
- 공격자 가정: 악의적 대리인, 토큰을 훔친 제3자, 호기심 많은 중계 운영자(내용 열람), DB 수정 권한을 가진 내부자(감사 로그).
- 범위 밖: 정보주체 기기 탈취, 중계가 공개키를 바꿔치기하는 경우(한계로 문서화).

## 상태 전이
RECEIVED → VERIFIED → TRANSFERRING → COMPLETED / REJECTED / REVOKED / FAILED

## 검증 순서 (relay/verify/TransferRequestVerifier)
위임 존재 → 대리인 일치 → 철회 → 만료 → 기관 일치 → 항목 비어 있지 않음 → 위임 범위 → 사전협의 범위 → nonce 중복 → 호출 한도

## API
정보주체(가짜 로그인):
- POST /api/subjects, POST /api/subjects/{id}/keys (공개키 등록)
- POST /api/delegations, GET /api/delegations?subjectId=, DELETE /api/delegations/{id}?subjectId= (철회)
- GET /api/me/transfers?subjectId= (전송 내역, 내용 없음)
- GET /api/agents, GET /api/providers, POST /api/agents (대리인 등록과 사전협의)
대리인(mTLS, 본문 서명 X-Body-Signature):
- POST /relay/v1/transfer-requests, GET /relay/v1/transfer-requests/{id}
기관(relay만 호출, mTLS와 일회용 토큰):
- POST /provider/v1/records
관리자(인증서 CN=admin):
- GET /admin/audit/verify, POST /admin/audit/anchor

## 단계
PLAN.md 8절. 1~4단계 구현과 실험 완료, 5단계는 노션 정리와 Windows에서의 실행 확인만 남음. 결과는 docs/RESULTS.md(자동 생성), 코드 설명은 docs/CODE_GUIDE.md.

## 구현된 보안 장치
- mTLS: 대리인↔relay, relay↔기관. 대리인은 인증서 지문으로 식별, 요구 본문은 같은 인증서의 키로 서명(X-Body-Signature).
- 토큰: relay 개인키로 서명한 60초 일회용. claims에 기관(aud), 항목, 요구 번호, 인증서 지문(cnf)을 넣고 기관이 TLS로 제시된 인증서 지문과 대조.
- 암호화: 기관이 정보주체 공개키로 JWE(RSA-OAEP-256 + A256GCM)로 암호화. 항목 목록(manifest)은 기관이 서명해 relay가 범위만 확인.
- 동시성: 접수 판정은 대리인 행 잠금, 완료와 철회는 위임 행 잠금으로 순서를 정함.
- 감사 로그: 해시 연결 + relay 서명 앵커를 DB 밖 파일(relay/anchors/anchors.jsonl)에 저장. GET /admin/audit/verify.

## 알려진 한계 (문서·README에 그대로 적을 것)
- relay가 정보주체 공개키를 바꿔치기하면 막지 못한다.
- 감사 로그는 탐지만 한다. 마지막 앵커 이후 기록은 보호가 약하고 앵커 파일이 지워지면 끝부분 삭제를 못 잡는다.
- 기관의 사용한 토큰 번호(jti)는 메모리에만 있어 재시작하면 사라진다.
- /admin/** 은 관리자 인증서(CN=admin)가 필요하지만, 정보주체용 /api/** 는 로그인이 가짜(정보주체 id만 사용)라 열려 있다.
- 같은 대리인의 요구는 접수 판정에서 한 줄로 선다(호출 한도를 정확히 지키려는 대가). 감사 로그 쓰기는 전체가 한 줄로 선다.
- 멱등키로 재시도하면 상태만 돌려준다. 암호문을 저장하지 않으므로 응답을 잃어버리면 새로 요구해야 한다.
- 평가용 스위치(relay.eval.*, provider.eval.*, /eval/tokens 훅)가 코드에 있다. 기본은 꺼짐이며 운영에서는 설정하지 않는다.
- 감사 로그의 앵커는 relay 개인키로 서명하므로 relay 서버가 통째로 탈취되면 앵커도 위조된다(외부 시간 증명 등은 범위 밖).
- 성능 수치는 한 머신에서 클라이언트, relay, 기관, DB가 같이 돌 때의 상대 비교이며 TLS 구성이 다른 A, B와는 비교하지 않았다.
- 토큰 서명 검증용 relay 공개키와 기관 인증서는 개발 환경에서 파일로 공유한다.
