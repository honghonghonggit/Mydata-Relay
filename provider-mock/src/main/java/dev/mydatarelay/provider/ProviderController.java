package dev.mydatarelay.provider;

import jakarta.servlet.http.HttpServletRequest;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/provider/v1")
public class ProviderController {
    public record RecordsRequest(String requestId, UUID subjectRef, List<String> fields) {
    }

    private final TokenVerifier tokens;
    private final String providerId;
    private final Set<String> ownFields;

    public ProviderController(@Value("${provider.id}") String providerId,
                              @Value("${provider.token-secret}") String secret,
                              @Value("${provider.fields.${provider.id}}") String fields) {
        this.providerId = providerId;
        this.tokens = new TokenVerifier(secret, providerId);
        this.ownFields = Set.of(fields.split(","));
    }

    @PostMapping("/records")
    public ResponseEntity<?> records(@RequestHeader(value = "Authorization", required = false) String auth,
                                     @RequestBody RecordsRequest body, HttpServletRequest http) {
        // mTLS: 호출자는 relay 인증서여야 한다 (CN=relay). 신뢰 CA 검증은 TLS 계층이 이미 했다.
        var certs = (X509Certificate[]) http.getAttribute("jakarta.servlet.request.X509Certificate");
        if (certs == null || certs.length == 0 || !certs[0].getSubjectX500Principal().getName().equals("CN=relay"))
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("error", "caller is not relay"));
        String token = auth != null && auth.startsWith("Bearer ") ? auth.substring(7) : null;
        TokenVerifier.Claims claims;
        try {
            claims = tokens.verifyAndConsume(token, Instant.now());
        } catch (TokenVerifier.Invalid e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", e.getMessage()));
        }
        if (!claims.requestId().equals(body.requestId()) || !claims.fields().containsAll(body.fields()))
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("error", "request exceeds token"));
        if (!ownFields.containsAll(body.fields()))
            return ResponseEntity.badRequest().body(Map.of("error", "unknown field"));
        List<Map<String, Object>> out = new ArrayList<>();
        for (String f : body.fields()) {
            Map<String, Object> rec = new LinkedHashMap<>();
            rec.put("field", f);
            rec.put("value", synthetic(body.subjectRef(), f));
            out.add(rec);
        }
        // 1단계: 평문 반환. 2단계에서 정보주체 공개키로 암호화(JWE)한다.
        return ResponseEntity.ok(Map.of("provider", providerId, "records", out));
    }

    /** 합성 데이터: 주체와 항목에서 결정적으로 만든다. 실제 정보가 아니다. */
    private static long synthetic(UUID subject, String field) {
        return Math.floorMod((subject.toString() + field).hashCode(), 10_000_000L);
    }
}
