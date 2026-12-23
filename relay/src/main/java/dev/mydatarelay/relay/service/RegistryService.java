package dev.mydatarelay.relay.service;

import dev.mydatarelay.relay.audit.AuditService;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.time.OffsetDateTime;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** 정보주체, 대리인(사전협의 포함), 위임, 철회 관리. */
@Service
public class RegistryService {
    public record Agreement(String providerId, String field, int rateLimitPerMin) {
    }

    private static final Pattern FIELD = Pattern.compile("^[a-z][a-z_]{0,31}$");
    private final JdbcClient jdbc;
    private final AuditService audit;
    private final JsonMapper json = JsonMapper.builder().build();

    public RegistryService(JdbcClient jdbc, AuditService audit) {
        this.jdbc = jdbc;
        this.audit = audit;
    }

    public static String fingerprint(X509Certificate cert) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public UUID createSubject(String displayName) {
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO subject (id, display_name) VALUES (?,?)").params(id, displayName).update();
        audit.append("SUBJECT_CREATED", id, Map.of());
        return id;
    }

    /**
     * 정보주체의 공개키(JWK) 등록. 기관은 이 키로 정보를 암호화하고 개인키는 브라우저에만 있다.
     * 개인키 성분이 섞여 있으면 거절한다. 새 키를 등록하면 이전 키는 폐기 표시한다.
     * 한계: 이 키를 relay가 바꿔치기하면 막을 수 없다(PLAN.md 5절).
     */
    @Transactional
    public UUID registerSubjectKey(UUID subjectId, String publicJwk) {
        JsonNode k;
        try {
            k = json.readTree(publicJwk);
        } catch (Exception e) {
            throw new IllegalArgumentException("publicJwk is not JSON");
        }
        if (!"RSA".equals(k.path("kty").asString()) || !k.has("n") || !k.has("e"))
            throw new IllegalArgumentException("publicJwk must be an RSA public key");
        for (String priv : List.of("d", "p", "q", "dp", "dq", "qi", "oth"))
            if (k.has(priv)) throw new IllegalArgumentException("private key material is not allowed");
        jdbc.sql("SELECT id FROM subject WHERE id=?").param(subjectId).query(UUID.class).optional()
                .orElseThrow(() -> new IllegalArgumentException("unknown subject"));
        jdbc.sql("UPDATE subject_key SET revoked_at = now() WHERE subject_id=? AND revoked_at IS NULL").param(subjectId).update();
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO subject_key (id, subject_id, public_jwk) VALUES (?,?,?)").params(id, subjectId, publicJwk).update();
        audit.append("SUBJECT_KEY_REGISTERED", subjectId, Map.of("keyId", id.toString()));
        return id;
    }

    @Transactional
    public UUID registerAgent(String name, String certPem, List<Agreement> agreements) throws Exception {
        X509Certificate cert = dev.mydatarelay.relay.crypto.Keys.certFromPem(certPem);
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO agent (id, name, cert_fingerprint) VALUES (?,?,?)")
                .params(id, name, fingerprint(cert)).update();
        for (Agreement a : agreements) {
            requireField(a.field());
            jdbc.sql("INSERT INTO agent_agreement (id, agent_id, provider_id, field, rate_limit_per_min) VALUES (?,?,?,?,?)")
                    .params(UUID.randomUUID(), id, a.providerId(), a.field(), a.rateLimitPerMin()).update();
        }
        audit.append("AGENT_REGISTERED", null, Map.of("agentId", id.toString(), "name", name,
                "agreements", agreements.size()));
        return id;
    }

    @Transactional
    public UUID createDelegation(UUID subjectId, UUID agentId, String providerId, String purpose,
                                 Set<String> fields, OffsetDateTime expiresAt) {
        if (purpose == null || purpose.isBlank()) throw new IllegalArgumentException("purpose required");
        if (fields == null || fields.isEmpty()) throw new IllegalArgumentException("fields required");
        if (!expiresAt.isAfter(OffsetDateTime.now())) throw new IllegalArgumentException("expiresAt must be future");
        fields.forEach(RegistryService::requireField);
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO delegation (id, subject_id, agent_id, provider_id, purpose, expires_at) VALUES (?,?,?,?,?,?)")
                .params(id, subjectId, agentId, providerId, purpose, expiresAt).update();
        for (String f : fields)
            jdbc.sql("INSERT INTO delegation_item (delegation_id, field) VALUES (?,?)").params(id, f).update();
        audit.append("DELEGATION_CREATED", subjectId, Map.of("delegationId", id.toString(), "agentId", agentId.toString(),
                "providerId", providerId, "fields", fields.stream().sorted().toList(), "expiresAt", expiresAt.toString()));
        return id;
    }

    /** 철회는 한 번의 UPDATE. 이미 철회됐거나 다른 주체의 위임이면 false. */
    public boolean revoke(UUID delegationId, UUID subjectId) {
        boolean done = jdbc.sql("UPDATE delegation SET revoked_at = now() WHERE id = ? AND subject_id = ? AND revoked_at IS NULL")
                .params(delegationId, subjectId).update() == 1;
        if (done) audit.append("DELEGATION_REVOKED", subjectId, Map.of("delegationId", delegationId.toString()));
        return done;
    }

    private static void requireField(String f) {
        if (!FIELD.matcher(f).matches()) throw new IllegalArgumentException("bad field name: " + f);
    }
}
