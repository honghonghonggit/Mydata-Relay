package dev.mydatarelay.relay.api;

import dev.mydatarelay.relay.crypto.Keys;
import dev.mydatarelay.relay.service.RegistryService;
import dev.mydatarelay.relay.service.TransferService;
import jakarta.servlet.http.HttpServletRequest;
import java.security.cert.X509Certificate;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.*;
import tools.jackson.databind.json.JsonMapper;

@RestController
public class Controllers {
    public record SubjectBody(String displayName) {
    }

    public record AgentBody(String name, String certPem, List<RegistryService.Agreement> agreements) {
    }

    public record DelegationBody(UUID subjectId, UUID agentId, String providerId, String purpose,
                                 Set<String> fields, OffsetDateTime expiresAt) {
    }

    public record TransferBody(UUID delegationId, String providerId, Set<String> fields, String nonce,
                               String idempotencyKey) {
    }

    public record KeyBody(String publicJwk) {
    }

    private record AgentIdentity(UUID id, X509Certificate cert) {
    }

    private final JsonMapper json = JsonMapper.builder().build();
    private final RegistryService registry;
    private final TransferService transfers;
    private final JdbcClient jdbc;

    public Controllers(RegistryService registry, TransferService transfers, JdbcClient jdbc) {
        this.registry = registry;
        this.transfers = transfers;
        this.jdbc = jdbc;
    }

    // ---- 정보주체 쪽 (1단계: 가짜 로그인, 주체 id를 그대로 신뢰) ----
    @PostMapping("/api/subjects")
    public ResponseEntity<?> subject(@RequestBody SubjectBody b) {
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("id", registry.createSubject(b.displayName())));
    }

    @PostMapping("/api/subjects/{id}/keys")
    public ResponseEntity<?> subjectKey(@PathVariable UUID id, @RequestBody KeyBody b) {
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("id", registry.registerSubjectKey(id, b.publicJwk())));
    }

    @PostMapping("/api/agents")
    public ResponseEntity<?> agent(@RequestBody AgentBody b) throws Exception {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(Map.of("id", registry.registerAgent(b.name(), b.certPem(), b.agreements())));
    }

    @PostMapping("/api/delegations")
    public ResponseEntity<?> delegate(@RequestBody DelegationBody b) {
        UUID id = registry.createDelegation(b.subjectId(), b.agentId(), b.providerId(), b.purpose(), b.fields(), b.expiresAt());
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("id", id));
    }

    @DeleteMapping("/api/delegations/{id}")
    public ResponseEntity<?> revoke(@PathVariable UUID id, @RequestParam UUID subjectId) {
        return registry.revoke(id, subjectId) ? ResponseEntity.noContent().build()
                : ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "not found or already revoked"));
    }

    // ---- 대리인 쪽 (mTLS 필수) ----
    /**
     * 본문은 대리인 개인키로 서명해 X-Body-Signature(base64url, RSA-SHA256)에 담는다.
     * 서명 검증에 쓰는 공개키는 mTLS로 제시한 바로 그 인증서의 것이라, 연결 주체와 서명 주체가 같아야 통과한다.
     */
    @PostMapping("/relay/v1/transfer-requests")
    public ResponseEntity<?> transfer(@RequestBody byte[] raw,
                                      @RequestHeader(value = "X-Body-Signature", required = false) String sig,
                                      HttpServletRequest http) {
        AgentIdentity agent = agent(http);
        if (agent == null) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "client certificate not registered"));
        TransferBody b;
        try {
            b = json.readValue(raw, TransferBody.class);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(Map.of("error", "invalid JSON"));
        }
        boolean sigOk;
        try {
            sigOk = sig != null && Keys.verify(agent.cert().getPublicKey(), raw, Keys.unb64u(sig));
        } catch (IllegalArgumentException e) {
            sigOk = false;
        }
        if (!sigOk) return ResponseEntity.status(HttpStatus.FORBIDDEN).body(transfers.rejectBadSignature(agent.id(), b.delegationId()));
        var r = transfers.create(agent.id(), new TransferService.Command(b.delegationId(), b.providerId(),
                b.fields() == null ? Set.of() : b.fields(), b.nonce(), b.idempotencyKey()));
        HttpStatus s = switch (r.status()) {
            case "COMPLETED" -> HttpStatus.CREATED;
            case "REJECTED", "REVOKED" -> HttpStatus.FORBIDDEN;
            default -> HttpStatus.BAD_GATEWAY;
        };
        return ResponseEntity.status(s).body(r);
    }

    @GetMapping("/relay/v1/transfer-requests/{id}")
    public ResponseEntity<?> status(@PathVariable UUID id, HttpServletRequest http) {
        AgentIdentity agent = agent(http);
        if (agent == null) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        return transfers.status(agent.id(), id).<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    /** TLS 계층이 CA 검증을 끝낸 클라이언트 인증서의 지문으로 등록된 대리인을 찾는다. */
    private AgentIdentity agent(HttpServletRequest http) {
        var certs = (X509Certificate[]) http.getAttribute("jakarta.servlet.request.X509Certificate");
        if (certs == null || certs.length == 0) return null;
        return jdbc.sql("SELECT id FROM agent WHERE cert_fingerprint=?").param(RegistryService.fingerprint(certs[0]))
                .query(UUID.class).optional().map(id -> new AgentIdentity(id, certs[0])).orElse(null);
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<?> bad(IllegalArgumentException e) {
        return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
    }
}
