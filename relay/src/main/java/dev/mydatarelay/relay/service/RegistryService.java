package dev.mydatarelay.relay.service;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.OffsetDateTime;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** 정보주체, 대리인(사전협의 포함), 위임, 철회 관리. */
@Service
public class RegistryService {
    public record Agreement(String providerId, String field, int rateLimitPerMin) {
    }

    private static final Pattern FIELD = Pattern.compile("^[a-z][a-z_]{0,31}$");
    private final JdbcClient jdbc;

    public RegistryService(JdbcClient jdbc) {
        this.jdbc = jdbc;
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
        return id;
    }

    @Transactional
    public UUID registerAgent(String name, String certPem, List<Agreement> agreements) throws Exception {
        X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(certPem.getBytes(StandardCharsets.US_ASCII)));
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO agent (id, name, cert_fingerprint) VALUES (?,?,?)")
                .params(id, name, fingerprint(cert)).update();
        for (Agreement a : agreements) {
            requireField(a.field());
            jdbc.sql("INSERT INTO agent_agreement (id, agent_id, provider_id, field, rate_limit_per_min) VALUES (?,?,?,?,?)")
                    .params(UUID.randomUUID(), id, a.providerId(), a.field(), a.rateLimitPerMin()).update();
        }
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
        return id;
    }

    /** 철회는 한 번의 UPDATE. 이미 철회됐거나 다른 주체의 위임이면 false. */
    public boolean revoke(UUID delegationId, UUID subjectId) {
        return jdbc.sql("UPDATE delegation SET revoked_at = now() WHERE id = ? AND subject_id = ? AND revoked_at IS NULL")
                .params(delegationId, subjectId).update() == 1;
    }

    private static void requireField(String f) {
        if (!FIELD.matcher(f).matches()) throw new IllegalArgumentException("bad field name: " + f);
    }
}
