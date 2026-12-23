CREATE TABLE subject (
    id UUID PRIMARY KEY,
    display_name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE subject_key (
    id UUID PRIMARY KEY,
    subject_id UUID NOT NULL REFERENCES subject(id),
    public_jwk TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);
CREATE TABLE agent (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    cert_fingerprint TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- 사전협의: 대리인별 허용 기관, 항목, 분당 호출 한도
CREATE TABLE agent_agreement (
    id UUID PRIMARY KEY,
    agent_id UUID NOT NULL REFERENCES agent(id),
    provider_id TEXT NOT NULL,
    field TEXT NOT NULL,
    rate_limit_per_min INT NOT NULL,
    UNIQUE (agent_id, provider_id, field)
);
CREATE TABLE provider (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    sector TEXT NOT NULL,
    base_url TEXT NOT NULL
);
CREATE TABLE delegation (
    id UUID PRIMARY KEY,
    subject_id UUID NOT NULL REFERENCES subject(id),
    agent_id UUID NOT NULL REFERENCES agent(id),
    provider_id TEXT NOT NULL REFERENCES provider(id),
    purpose TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);
CREATE TABLE delegation_item (
    delegation_id UUID NOT NULL REFERENCES delegation(id),
    field TEXT NOT NULL,
    PRIMARY KEY (delegation_id, field)
);
CREATE TABLE transfer_request (
    id UUID PRIMARY KEY,
    delegation_id UUID NOT NULL REFERENCES delegation(id),
    agent_id UUID NOT NULL REFERENCES agent(id),
    nonce TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    fields TEXT NOT NULL,
    status TEXT NOT NULL,
    reject_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (agent_id, nonce),
    UNIQUE (agent_id, idempotency_key)
);
CREATE TABLE issued_token (
    jti UUID PRIMARY KEY,
    transfer_request_id UUID NOT NULL REFERENCES transfer_request(id),
    provider_id TEXT NOT NULL REFERENCES provider(id),
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ
);
CREATE TABLE audit_event (
    seq BIGSERIAL PRIMARY KEY,
    event_type TEXT NOT NULL,
    subject_ref TEXT,
    detail TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE audit_anchor (
    id BIGSERIAL PRIMARY KEY,
    last_seq BIGINT NOT NULL,
    last_hash TEXT NOT NULL,
    signature TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
