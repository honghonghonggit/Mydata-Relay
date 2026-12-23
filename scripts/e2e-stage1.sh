#!/usr/bin/env bash
# 1단계 끝 기준 확인: 정상 요구 1건이 relay를 거쳐 기관까지 갔다 오는지, 거절 경로 몇 가지.
# 전제: certs/ 생성됨, PostgreSQL 실행 중, relay(8443)와 provider-mock(8444) 실행 중.
# 다시 실행하려면 먼저 DB를 비운다(대리인 인증서 지문이 UNIQUE): TRUNCATE ... CASCADE 또는 DB 재생성.
set -euo pipefail
cd "$(dirname "$0")/.."
R=https://localhost:8443
CA="--cacert certs/ca.pem"
AG="$CA --cert certs/agent.pem --key certs/agent-key.pem"
j() { python3 -c "import sys,json;print(json.load(sys.stdin)$1)"; }
post() { curl -s $CA -H 'Content-Type: application/json' -X POST "$R$1" -d "$2"; }
agent_post() { curl -s -o /dev/stderr -w '%{http_code}\n' $AG -H 'Content-Type: application/json' -X POST "$R/relay/v1/transfer-requests" -d "$1"; }

SUBJ=$(post /api/subjects '{"displayName":"합성 사용자"}' | j "['id']")
CERT=$(python3 -c "import json;print(json.dumps(open('certs/agent.pem').read()))")
AGENT=$(post /api/agents "{\"name\":\"agent-mock\",\"certPem\":$CERT,\"agreements\":[{\"providerId\":\"sec-a\",\"field\":\"balance\",\"rateLimitPerMin\":5},{\"providerId\":\"sec-a\",\"field\":\"holdings\",\"rateLimitPerMin\":5},{\"providerId\":\"sec-a\",\"field\":\"trades\",\"rateLimitPerMin\":5}]}" | j "['id']")
EXP=$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)
DEL=$(post /api/delegations "{\"subjectId\":\"$SUBJ\",\"agentId\":\"$AGENT\",\"providerId\":\"sec-a\",\"purpose\":\"자산 조회\",\"fields\":[\"balance\",\"holdings\"],\"expiresAt\":\"$EXP\"}" | j "['id']")
N=$RANDOM
echo "== 1. 정상 요구 (기대: 201 COMPLETED)"
agent_post "{\"delegationId\":\"$DEL\",\"providerId\":\"sec-a\",\"fields\":[\"balance\"],\"nonce\":\"n$N-1\",\"idempotencyKey\":\"k$N-1\"}"
echo "== 2. 같은 nonce 재전송 (기대: 403 DUPLICATE_NONCE)"
agent_post "{\"delegationId\":\"$DEL\",\"providerId\":\"sec-a\",\"fields\":[\"balance\"],\"nonce\":\"n$N-1\",\"idempotencyKey\":\"k$N-2\"}"
echo "== 3. 위임하지 않은 항목 trades (기대: 403 FIELD_NOT_DELEGATED)"
agent_post "{\"delegationId\":\"$DEL\",\"providerId\":\"sec-a\",\"fields\":[\"trades\"],\"nonce\":\"n$N-3\",\"idempotencyKey\":\"k$N-3\"}"
echo "== 4. 철회 후 요구 (기대: 204, 이후 403 DELEGATION_REVOKED)"
curl -s -o /dev/null -w '%{http_code}\n' $CA -X DELETE "$R/api/delegations/$DEL?subjectId=$SUBJ"
agent_post "{\"delegationId\":\"$DEL\",\"providerId\":\"sec-a\",\"fields\":[\"balance\"],\"nonce\":\"n$N-4\",\"idempotencyKey\":\"k$N-4\"}"
echo "== 5. 인증서 없이 요구 (기대: 401)"
curl -s -o /dev/null -w '%{http_code}\n' $CA -H 'Content-Type: application/json' -X POST "$R/relay/v1/transfer-requests" -d '{}'
