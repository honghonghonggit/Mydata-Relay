package dev.mydatarelay.provider;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.jwk.RSAKey;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.PrivateKey;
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
import tools.jackson.databind.json.JsonMapper;

@RestController
@RequestMapping("/provider/v1")
public class ProviderController {
    public record RecordsRequest(String requestId, String subjectPublicJwk, List<String> fields) {
    }

    private final Set<String> disabled;
    private final TokenVerifier tokens;
    private final String providerId;
    private final Set<String> ownFields;
    private final PrivateKey signingKey;
    private final JsonMapper json = JsonMapper.builder().build();

    public ProviderController(@Value("${provider.id}") String providerId,
                              @Value("${provider.cert-dir}") String certDir,
                              @Value("${provider.fields.${provider.id}}") String fields,
                              @Value("${provider.eval.disabled-defenses:}") String disabledCsv) {
        this.providerId = providerId;
        this.disabled = java.util.Arrays.stream(disabledCsv.split(",")).map(String::trim).filter(x -> !x.isEmpty())
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
        this.tokens = new TokenVerifier(Keys.certFromFile(Path.of(certDir, "relay.pem")).getPublicKey(), providerId, disabled);
        this.ownFields = Set.of(fields.split(","));
        this.signingKey = Keys.privateKeyFromFile(Path.of(certDir, "provider-key.pem"));
    }

    @PostMapping("/records")
    public ResponseEntity<?> records(@RequestHeader(value = "Authorization", required = false) String auth,
                                     @RequestBody RecordsRequest body, HttpServletRequest http) throws Exception {
        // mTLS: 신뢰 CA 검증은 TLS 계층이 했다. 여기서는 제시된 인증서 지문을 토큰의 cnf와 대조한다.
        var certs = (X509Certificate[]) http.getAttribute("jakarta.servlet.request.X509Certificate");
        if (certs == null || certs.length == 0)
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("error", "client certificate required"));
        String token = auth != null && auth.startsWith("Bearer ") ? auth.substring(7) : null;
        TokenVerifier.Claims claims;
        try {
            claims = tokens.verifyAndConsume(token, Keys.thumbprint(certs[0]), Instant.now());
        } catch (TokenVerifier.Invalid e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", e.getMessage()));
        }
        if (!claims.requestId().equals(body.requestId()) || body.fields() == null || body.fields().isEmpty()
                || !claims.fields().containsAll(body.fields()))
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("error", "request exceeds token"));
        if (!ownFields.containsAll(body.fields()))
            return ResponseEntity.badRequest().body(Map.of("error", "unknown field"));

        List<Map<String, Object>> out = new ArrayList<>();
        for (String f : body.fields().stream().sorted().toList()) {
            Map<String, Object> rec = new LinkedHashMap<>();
            rec.put("field", f);
            rec.put("value", synthetic(body.requestId(), f));
            out.add(rec);
        }
        // 정보주체 공개키로만 암호화한다(RSA-OAEP-256 + A256GCM). 이 서버 밖에서는 정보주체의 개인키 없이 열 수 없다.
        Map<String, Object> plain = new LinkedHashMap<>();
        plain.put("requestId", body.requestId());
        plain.put("provider", providerId);
        plain.put("records", out);
        boolean encrypt = !disabled.contains("D9"); // 평가 전용: 끄면 평문으로 응답
        JWEObject jwe = null;
        if (encrypt) {
            jwe = new JWEObject(new JWEHeader.Builder(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM).build(),
                    new Payload(json.writeValueAsString(plain)));
            jwe.encrypt(new RSAEncrypter(RSAKey.parse(body.subjectPublicJwk()).toRSAPublicKey()));
        }

        // 항목 목록은 서명해서 돌려준다. relay가 암호문을 열지 않고도 범위를 확인할 수 있다.
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("requestId", body.requestId());
        m.put("provider", providerId);
        m.put("fields", body.fields().stream().sorted().toList());
        String mb = Keys.b64u(json.writeValueAsString(m).getBytes(StandardCharsets.UTF_8));
        String manifest = mb + "." + Keys.b64u(Keys.sign(signingKey, mb.getBytes(StandardCharsets.US_ASCII)));
        return encrypt ? ResponseEntity.ok(Map.of("manifest", manifest, "jwe", jwe.serialize()))
                : ResponseEntity.ok(Map.of("manifest", manifest, "plain", plain));
    }

    /** 합성 데이터. 요구마다 값이 달라지며 실제 정보가 아니다. */
    private static long synthetic(String requestId, String field) {
        return 1_000_000L + Math.floorMod((requestId + field).hashCode(), 9_000_000L);
    }
}
