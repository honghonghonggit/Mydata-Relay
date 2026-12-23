package dev.mydatarelay.relay.service;

import dev.mydatarelay.relay.audit.AuditService;
import dev.mydatarelay.relay.crypto.Keys;
import dev.mydatarelay.relay.verify.RejectReason;
import dev.mydatarelay.relay.verify.TransferRequestVerifier;
import dev.mydatarelay.relay.verify.TransferRequestVerifier.Context;
import dev.mydatarelay.relay.verify.TransferRequestVerifier.Delegation;
import dev.mydatarelay.relay.verify.TransferRequestVerifier.Request;
import dev.mydatarelay.relay.verify.VerificationResult;
import java.nio.file.Path;
import java.security.PublicKey;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 전송요구 처리: 검증 → 상태 기록 → 토큰 발급 → 기관 호출.
 * 상태: RECEIVED → VERIFIED → TRANSFERRING → COMPLETED, 예외는 REJECTED / FAILED. (REVOKED는 4단계)
 * 대리인 반환값은 저장하지 않는다(전달만). 재시도(같은 멱등키)에는 저장된 상태만 돌려준다.
 */
@Service
public class TransferService {
    public record Command(UUID delegationId, String providerId, Set<String> fields, String nonce, String idempotencyKey) {
    }

    public record Result(UUID id, String status, RejectReason reason, Object payload) {
    }

    private final JdbcClient jdbc;
    private final TokenService tokens;
    private final RestClient providerClient;
    private final AuditService audit;
    private final PublicKey providerKey;
    private final TransferRequestVerifier verifier = new TransferRequestVerifier();
    private final JsonMapper json = JsonMapper.builder().build();

    public TransferService(JdbcClient jdbc, TokenService tokens, RestClient providerClient, AuditService audit,
                           @Value("${relay.cert-dir}") String certDir) {
        this.jdbc = jdbc;
        this.tokens = tokens;
        this.providerClient = providerClient;
        this.audit = audit;
        // 개발 환경은 기관이 같은 인증서를 쓴다. 기관별 인증서는 기관 등록 시 저장하도록 확장한다.
        this.providerKey = Keys.certFromFile(Path.of(certDir, "provider.pem")).getPublicKey();
    }

    /** 본문 서명이 인증서 주체와 맞지 않을 때. 기록만 남기고 거절한다. */
    public Result rejectBadSignature(UUID agentId, UUID delegationId) {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("agentId", agentId.toString());
        d.put("reason", RejectReason.BAD_SIGNATURE.name());
        audit.append("TRANSFER_REJECTED", null, d);
        return new Result(null, "REJECTED", RejectReason.BAD_SIGNATURE, null);
    }

    public Result create(UUID agentId, Command cmd) {
        Optional<Result> replay = jdbc.sql("SELECT id, status, reject_reason FROM transfer_request WHERE agent_id=? AND idempotency_key=?")
                .params(agentId, cmd.idempotencyKey())
                .query((rs, n) -> new Result(rs.getObject("id", UUID.class), rs.getString("status"),
                        rs.getString("reject_reason") == null ? null : RejectReason.valueOf(rs.getString("reject_reason")), null))
                .optional();
        if (replay.isPresent()) return replay.get();

        Delegation d = loadDelegation(cmd.delegationId());
        Set<String> agreed = Set.copyOf(jdbc.sql("SELECT field FROM agent_agreement WHERE agent_id=? AND provider_id=?")
                .params(agentId, cmd.providerId()).query(String.class).list());
        boolean nonceUsed = jdbc.sql("SELECT count(*) FROM transfer_request WHERE agent_id=? AND nonce=?")
                .params(agentId, cmd.nonce()).query(Integer.class).single() > 0;
        boolean overLimit = overRateLimit(agentId, cmd);
        VerificationResult v = verifier.verify(d, new Request(agentId, cmd.providerId(), cmd.fields()), agreed,
                new Context(nonceUsed, overLimit), Instant.now());

        UUID id = UUID.randomUUID();
        UUID subjectId = d == null ? null : jdbc.sql("SELECT subject_id FROM delegation WHERE id=?").params(cmd.delegationId())
                .query(UUID.class).optional().orElse(null);
        if (!v.ok()) {
            // 위임이 없거나 nonce가 중복이면 행을 만들 수 없다(FK, UNIQUE). 감사 로그에는 남는다.
            if (v.reason() == RejectReason.DELEGATION_NOT_FOUND || v.reason() == RejectReason.DUPLICATE_NONCE)
                return reject(null, agentId, subjectId, cmd, v.reason());
            if (!insert(id, agentId, cmd, "REJECTED", v.reason()))
                return reject(null, agentId, subjectId, cmd, RejectReason.DUPLICATE_NONCE);
            return reject(id, agentId, subjectId, cmd, v.reason());
        }
        // 정보주체의 현재 공개키. 없으면 암호화할 수 없으므로 기관을 호출하지 않는다.
        String jwk = jdbc.sql("SELECT public_jwk FROM subject_key WHERE subject_id=? AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1")
                .param(subjectId).query(String.class).optional().orElse(null);
        if (jwk == null) {
            if (!insert(id, agentId, cmd, "REJECTED", RejectReason.NO_SUBJECT_KEY))
                return reject(null, agentId, subjectId, cmd, RejectReason.DUPLICATE_NONCE);
            return reject(id, agentId, subjectId, cmd, RejectReason.NO_SUBJECT_KEY);
        }
        if (!insert(id, agentId, cmd, "VERIFIED", null))
            return reject(null, agentId, subjectId, cmd, RejectReason.DUPLICATE_NONCE);

        String baseUrl = jdbc.sql("SELECT base_url FROM provider WHERE id=?").params(cmd.providerId())
                .query(String.class).single();
        setStatus(id, "TRANSFERRING");
        try {
            String token = tokens.issue(id, cmd.providerId(), cmd.fields());
            Map<?, ?> body = providerClient.post().uri(baseUrl + "/provider/v1/records")
                    .header("Authorization", "Bearer " + token)
                    .body(Map.of("requestId", id.toString(), "subjectPublicJwk", jwk, "fields", List.copyOf(cmd.fields())))
                    .retrieve().body(Map.class);
            String manifest = body == null ? null : (String) body.get("manifest");
            String jwe = body == null ? null : (String) body.get("jwe");
            // 기관이 서명한 항목 목록이 요청한 범위 안인지 확인한다. 암호문 내용은 relay가 볼 수 없다.
            if (manifest == null || jwe == null || !manifestOk(manifest, id, cmd.fields())) {
                setStatus(id, "FAILED");
                log("TRANSFER_FAILED", subjectId, id, agentId, cmd, "PROVIDER_RESPONSE_INVALID");
                return new Result(id, "FAILED", null, null);
            }
            setStatus(id, "COMPLETED");
            log("TRANSFER_COMPLETED", subjectId, id, agentId, cmd, null);
            // 암호문은 저장하지 않고 그대로 대리인에게 전달한다.
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("manifest", manifest);
            out.put("jwe", jwe);
            return new Result(id, "COMPLETED", null, out);
        } catch (RestClientException e) {
            setStatus(id, "FAILED");
            log("TRANSFER_FAILED", subjectId, id, agentId, cmd, "PROVIDER_UNREACHABLE_OR_REFUSED");
            return new Result(id, "FAILED", null, null);
        }
    }

    private Result reject(UUID id, UUID agentId, UUID subjectId, Command cmd, RejectReason reason) {
        log("TRANSFER_REJECTED", subjectId, id, agentId, cmd, reason.name());
        return new Result(id, "REJECTED", reason, null);
    }

    /** 감사 기록. 개인정보 원문과 암호문은 넣지 않는다(항목 이름과 식별자만). */
    private void log(String type, UUID subjectId, UUID id, UUID agentId, Command cmd, String note) {
        Map<String, Object> d = new LinkedHashMap<>();
        if (id != null) d.put("transferRequestId", id.toString());
        d.put("delegationId", String.valueOf(cmd.delegationId()));
        d.put("agentId", agentId.toString());
        d.put("providerId", String.valueOf(cmd.providerId()));
        d.put("fields", cmd.fields().stream().sorted().toList());
        if (note != null) d.put("reason", note);
        audit.append(type, subjectId, d);
    }

    /** manifest = base64url(JSON).base64url(기관 서명). 요구 번호가 같고 항목이 요청 범위 안이어야 한다. */
    private boolean manifestOk(String manifest, UUID id, Set<String> requested) {
        try {
            String[] p = manifest.split("\\.");
            if (p.length != 2) return false;
            if (!Keys.verify(providerKey, p[0].getBytes(java.nio.charset.StandardCharsets.US_ASCII), Keys.unb64u(p[1])))
                return false;
            JsonNode m = json.readTree(Keys.unb64u(p[0]));
            if (!id.toString().equals(m.path("requestId").asString())) return false;
            for (JsonNode f : m.path("fields")) if (!requested.contains(f.asString())) return false;
            return m.path("fields").size() > 0;
        } catch (Exception e) {
            return false;
        }
    }

    public Optional<Result> status(UUID agentId, UUID id) {
        return jdbc.sql("SELECT id, status, reject_reason FROM transfer_request WHERE id=? AND agent_id=?")
                .params(id, agentId)
                .query((rs, n) -> new Result(rs.getObject("id", UUID.class), rs.getString("status"),
                        rs.getString("reject_reason") == null ? null : RejectReason.valueOf(rs.getString("reject_reason")), null))
                .optional();
    }

    private Delegation loadDelegation(UUID id) {
        return jdbc.sql("SELECT id, agent_id, provider_id, expires_at, revoked_at FROM delegation WHERE id=?").params(id)
                .query((rs, n) -> {
                    Set<String> items = Set.copyOf(jdbc.sql("SELECT field FROM delegation_item WHERE delegation_id=?")
                            .params(id).query(String.class).list());
                    OffsetDateTime rev = rs.getObject("revoked_at", OffsetDateTime.class);
                    return new Delegation(id, rs.getObject("agent_id", UUID.class), rs.getString("provider_id"), items,
                            rs.getObject("expires_at", OffsetDateTime.class).toInstant(), rev == null ? null : rev.toInstant());
                }).optional().orElse(null);
    }

    /** 사전협의의 분당 호출 한도 중 요청 항목에 걸린 가장 작은 값을 넘으면 거절. 최근 1분의 모든 시도를 센다. */
    private boolean overRateLimit(UUID agentId, Command cmd) {
        if (cmd.fields().isEmpty()) return false;
        Integer limit = jdbc.sql("SELECT min(rate_limit_per_min) FROM agent_agreement WHERE agent_id=:a AND provider_id=:p AND field IN (:f)")
                .param("a", agentId).param("p", cmd.providerId()).param("f", cmd.fields()).query(Integer.class).optional().orElse(null);
        if (limit == null) return false; // 협의 없음은 FIELD_NOT_AGREED가 거절한다
        int recent = jdbc.sql("SELECT count(*) FROM transfer_request t JOIN delegation d ON d.id=t.delegation_id WHERE t.agent_id=? AND d.provider_id=? AND t.created_at > now() - interval '1 minute'")
                .params(agentId, cmd.providerId()).query(Integer.class).single();
        return recent >= limit;
    }

    private boolean insert(UUID id, UUID agentId, Command c, String status, RejectReason reason) {
        try {
            jdbc.sql("INSERT INTO transfer_request (id, delegation_id, agent_id, nonce, idempotency_key, fields, status, reject_reason) VALUES (?,?,?,?,?,?,?,?)")
                    .params(id, c.delegationId(), agentId, c.nonce(), c.idempotencyKey(),
                            String.join(",", c.fields().stream().sorted().toList()), status, reason == null ? null : reason.name())
                    .update();
            return true;
        } catch (DuplicateKeyException e) {
            return false; // 동시 재전송: UNIQUE 제약이 마지막 방어선
        }
    }

    private void setStatus(UUID id, String status) {
        jdbc.sql("UPDATE transfer_request SET status=? WHERE id=?").params(status, id).update();
    }
}
