-- 철회 동시성: 전달 완료 시각을 DB 시계로 기록해 "철회 이후 전달 0건"을 DB에서 직접 검증할 수 있게 한다.
ALTER TABLE transfer_request ADD COLUMN completed_at TIMESTAMPTZ;
-- 호출 한도 검사는 대리인별 최근 1분 행 수를 센다. 인덱스가 없으면 행이 쌓일수록 느려진다(4단계 부하 측정에서 확인).
CREATE INDEX idx_transfer_request_agent_created ON transfer_request (agent_id, created_at);
