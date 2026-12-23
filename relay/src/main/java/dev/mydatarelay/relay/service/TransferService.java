package dev.mydatarelay.relay.service;

import dev.mydatarelay.relay.audit.AuditService;
import dev.mydatarelay.relay.config.Defenses;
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
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 전송요구 처리: 검증 → 상태 기록 → 토큰 발급 → 기관 호출.
 * 상태: RECEIVED → VERIFIED → TRANSFERRING → COMPLETED, 예외는 REJECTED / FAILED / REVOKED(기관 호출 중 철회).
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
    private final TransferRequestVerifier verifier;
    private final Defenses defenses;
    private final TransactionTemplate tx;
    private final JsonMapper json = JsonMapper.builder().build();

    public TransferService(JdbcClient jdbc, TokenService tokens, RestClient providerClient, AuditService audit, Defenses defenses, TransactionTemplate tx,
                           @Value("${relay.cert-dir}") String certDir) {
        this.jdbc = jdbc;
        this.tokens = tokens;
        this.providerClient = providerClient;
        this.audit = audit;
        this.defenses = defenses;
        this.tx = tx;
        this.verifier = new TransferRequestVerifier(defenses.disabled());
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

    /** 접수 판정 결과. replay가 있으면 재시도라 저장된 상태를 그대로 돌려준다. reason이 있으면 거절. */
    private record Admission(Result replay, UUID id, UUID subjectId, String jwk, RejectReason reason) {
    }

    /**
     * 접수 판정(재시도 확인, 검증, 행 기록)을 한 트랜잭션으로 묶고 대리인 행을 먼저 잠근다.
     * 호출 한도와 nonce는 "세어 보고 → 넣는" 검사라서, 잠그지 않으면 동시에 온 요구들이 서로를 못 보고 함께 통과한다.
     * 잠금은 대리인별이라 다른 대리인의 요구는 기다리지 않는다. 느린 기관 호출은 이 트랜잭션 밖에서 한다.
     */
    private Admission admit(UUID agentId, Command cmd) {
        if (!defenses.off("D8") && !defenses.off("D8L")) // D8L: 평가 전용(잠금만 끄기)
            jdbc.sql("SELECT id FROM agent WHERE id=? FOR NO KEY UPDATE").param(agentId).query(UUID.class).single();

        Optional<Result> replay = jdbc.sql("SELECT id, status, reject_reason FROM transfer_request WHERE agent_id=? AND idempotency_key=?")
                .params(agentId, cmd.idempotencyKey())
                .query((rs, n) -> new Result(rs.getObject("id", UUID.class), rs.getString("status"),
                        rs.getString("reject_reason") == null ? null : RejectReason.valueOf(rs.getString("reject_reason")), null))
                .optional();
        if (replay.isPresent()) return new Admission(replay.get(), null, null, null, null);

        Delegation d = loadDelegation(cmd.delegationId());
        Set<String> agreed = Set.copyOf(jdbc.sql("SELECT field FROM agent_agreement WHERE agent_id=? AND provider_id=?")
                .params(agentId, cmd.providerId()).query(String.class).list());
        boolean nonceUsed = jdbc.sql("SELECT count(*) FROM transfer_request WHERE agent_id=? AND nonce=?")
                .params(agentId, cmd.nonce()).query(Integer.class).single() > 0;
        VerificationResult v = verifier.verify(d, new Request(agentId, cmd.providerId(), cmd.fields()), agreed,
                new Context(nonceUsed, overRateLimit(agentId, cmd)), Instant.now());
        UUID subjectId = d == null ? null : jdbc.sql("SELECT subject_id FROM delegation WHERE id=?").param(cmd.delegationId())
                .query(UUID.class).single();
        RejectReason reason = v.reason();
        // 위임이 없거나 nonce가 중복이면 행을 만들 수 없다(FK, UNIQUE). 감사 로그에는 남는다.
        if (reason == RejectReason.DELEGATION_NOT_FOUND || reason == RejectReason.DUPLICATE_NONCE)
            return new Admission(null, null, subjectId, null, reason);
        // 정보주체의 현재 공개키. 없으면 암호화할 수 없으므로 기관을 호출하지 않는다.
        String jwk = jdbc.sql("SELECT public_jwk FROM subject_key WHERE subject_id=? AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1")
                .param(subjectId).query(String.class).optional().orElse(null);
        if (reason == null && jwk == null) reason = RejectReason.NO_SUBJECT_KEY;
        UUID id = UUID.randomUUID();
        insert(id, agentId, cmd, reason == null ? "VERIFIED" : "REJECTED", reason);
        return new Admission(null, id, subjectId, jwk, reason);
    }

    public Result create(UUID agentId, Command cmd) {
        Admission adm;
        try {
            adm = tx.execute(st -> admit(agentId, cmd));
        } catch (DuplicateKeyException e) {
            // 잠금이 없더라도 DB의 UNIQUE가 같은 nonce를 하나만 받아들인다(마지막 방어선)
            return reject(null, agentId, null, cmd, RejectReason.DUPLICATE_NONCE);
        }
        if (adm.replay() != null) return adm.replay();
        UUID id = adm.id();
        UUID subjectId = adm.subjectId();
        String jwk = adm.jwk();
        if (adm.reason() != null) return reject(id, agentId, subjectId, cmd, adm.reason());

        String baseUrl = jdbc.sql("SELECT base_url FROM provider WHERE id=?").params(cmd.providerId())
                .query(String.class).single();
        setStatus(id, "TRANSFERRING");
        try {
            String token = tokens.issue(id, cmd.providerId(), cmd.fields());
            Map<String, Object> req = Map.of("requestId", id.toString(), "subjectPublicJwk", jwk, "fields", List.copyOf(cmd.fields()));
            Map<?, ?> body;
            try {
                body = callProvider(baseUrl, token, req);
            } catch (org.springframework.web.client.ResourceAccessException e) {
                // 연결 자체가 안 된 경우(기관이 요청을 받지 못함)에만 한 번 더 시도한다. 시간 초과는 기관이 처리했을 수 있어 재시도하지 않는다.
                if (!(rootCause(e) instanceof java.net.ConnectException)) throw e;
                body = callProvider(baseUrl, token, req);
            }
            String manifest = body == null ? null : (String) body.get("manifest");
            String jwe = body == null ? null : (String) body.get("jwe");
            Object plain = body == null ? null : body.get("plain"); // D9를 끈 평가용 응답에서만 있다
            // 기관이 서명한 항목 목록이 요청한 범위 안인지 확인한다. 암호문 내용은 relay가 볼 수 없다.
            if (manifest == null || (jwe == null && plain == null) || !manifestOk(manifest, id, cmd.fields())) {
                setStatus(id, "FAILED");
                log("TRANSFER_FAILED", subjectId, id, agentId, cmd, "PROVIDER_RESPONSE_INVALID");
                return new Result(id, "FAILED", null, null);
            }
            if (!completeIfNotRevoked(id, cmd.delegationId())) {
                // 기관 호출 중에 철회됐다. 암호문은 버리고 대리인에게 주지 않는다.
                log("TRANSFER_REVOKED", subjectId, id, agentId, cmd, "REVOKED_IN_FLIGHT");
                return new Result(id, "REVOKED", RejectReason.DELEGATION_REVOKED, null);
            }
            log("TRANSFER_COMPLETED", subjectId, id, agentId, cmd, null);
            // 암호문은 저장하지 않고 그대로 대리인에게 전달한다.
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("manifest", manifest);
            if (jwe != null) out.put("jwe", jwe);
            if (plain != null) out.put("plain", plain);
            return new Result(id, "COMPLETED", null, out);
        } catch (RestClientException e) {
            // 기관 장애: 연결 불가, 시간 초과, 오류 응답. 저장된 상태는 FAILED이고 대리인은 새 nonce로 다시 요구한다.
            String why = failureKind(e);
            setStatus(id, "FAILED");
            log("TRANSFER_FAILED", subjectId, id, agentId, cmd, why);
            return new Result(id, "FAILED", null, Map.of("failure", why));
        }
    }

    private Map<?, ?> callProvider(String baseUrl, String token, Map<String, Object> req) {
        return providerClient.post().uri(baseUrl + "/provider/v1/records")
                .header("Authorization", "Bearer " + token).body(req).retrieve().body(Map.class);
    }

    private static Throwable rootCause(Throwable t) {
        while (t.getCause() != null && t.getCause() != t) t = t.getCause();
        return t;
    }

    private static String failureKind(RestClientException e) {
        Throwable root = rootCause(e);
        if (root instanceof java.net.http.HttpTimeoutException || root instanceof java.net.SocketTimeoutException)
            return "PROVIDER_TIMEOUT";
        if (e instanceof org.springframework.web.client.ResourceAccessException) return "PROVIDER_UNREACHABLE";
        return "PROVIDER_REFUSED";
    }

    /**
     * 완료 처리와 철회의 순서를 DB 행 잠금으로 정한다.
     * 위임 행을 FOR SHARE로 잠근 채 철회 여부를 읽고 같은 트랜잭션에서 COMPLETED로 바꾼다.
     * 철회(UPDATE)는 행의 배타 잠금이 필요하므로 이 트랜잭션이 끝날 때까지 기다린다.
     * 그래서 철회 시각 이후에 COMPLETED가 되는 요구는 없다(completed_at < revoked_at 또는 REVOKED).
     * 평가 전용 스위치 D6R(재확인 끄기), D6(철회 확인 전부 끄기)을 켜면 이 확인을 건너뛴다.
     */
    private boolean completeIfNotRevoked(UUID id, UUID delegationId) {
        boolean skip = defenses.off("D6") || defenses.off("D6R");
        return Boolean.TRUE.equals(tx.execute(st -> {
            if (!skip) {
                OffsetDateTime rev = jdbc.sql("SELECT revoked_at FROM delegation WHERE id=? FOR SHARE").param(delegationId)
                        .query((rs, n) -> rs.getObject(1, OffsetDateTime.class)).list().get(0);
                if (rev != null) {
                    setStatus(id, "REVOKED");
                    return false;
                }
            }
            jdbc.sql("UPDATE transfer_request SET status='COMPLETED', completed_at=clock_timestamp() WHERE id=?").param(id).update();
            return true;
        }));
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
        // 항목을 먼저 따로 읽는다. 조회 콜백 안에서 또 조회하면 요청 하나가 DB 연결을 두 개 잡아, 요구가 몰릴 때 서로 기다리다 멈춘다.
        Set<String> items = Set.copyOf(jdbc.sql("SELECT field FROM delegation_item WHERE delegation_id=?")
                .param(id).query(String.class).list());
        return jdbc.sql("SELECT agent_id, provider_id, expires_at, revoked_at FROM delegation WHERE id=?").param(id)
                .query((rs, n) -> {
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

    private void insert(UUID id, UUID agentId, Command c, String status, RejectReason reason) {
        // now()는 트랜잭션 시작 시각이라 잠금을 기다린 시간만큼 과거가 된다. 한도 계산이 어긋나지 않게 clock_timestamp()를 쓴다.
        jdbc.sql("INSERT INTO transfer_request (id, delegation_id, agent_id, nonce, idempotency_key, fields, status, reject_reason, created_at) VALUES (?,?,?,?,?,?,?,?,clock_timestamp())")
                .params(id, c.delegationId(), agentId,
                        // D1을 끄면 DB의 nonce UNIQUE도 피하도록 값을 매번 다르게 저장한다(평가 전용).
                        defenses.off("D1") ? c.nonce() + "#" + UUID.randomUUID() : c.nonce(), c.idempotencyKey(),
                        String.join(",", c.fields().stream().sorted().toList()), status, reason == null ? null : reason.name())
                .update();
    }

    private void setStatus(UUID id, String status) {
        jdbc.sql("UPDATE transfer_request SET status=? WHERE id=?").params(status, id).update();
    }
}
