package dev.mydatarelay.provider;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * relay가 발급한 일회용 토큰 검증. 형식: base64url(claims JSON) + "." + base64url(HMAC-SHA256).
 * claims: jti, aud(기관 id), fields, exp(epoch 초). 사용한 jti는 만료까지 기억해 재사용을 막는다.
 */
public class TokenVerifier {
    public record Claims(String jti, Set<String> fields, String requestId) {
    }

    public static class Invalid extends Exception {
        public Invalid(String m) {
            super(m);
        }
    }

    private final byte[] secret;
    private final String providerId;
    private final JsonMapper mapper = JsonMapper.builder().build();
    private final ConcurrentHashMap<String, Long> used = new ConcurrentHashMap<>();

    public TokenVerifier(String secret, String providerId) {
        this.secret = secret.getBytes(StandardCharsets.UTF_8);
        this.providerId = providerId;
    }

    public Claims verifyAndConsume(String token, Instant now) throws Invalid {
        String[] parts = token == null ? new String[0] : token.split("\\.");
        if (parts.length != 2) throw new Invalid("malformed");
        byte[] expected;
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            expected = mac.doFinal(parts[0].getBytes(StandardCharsets.US_ASCII));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        byte[] given;
        try {
            given = Base64.getUrlDecoder().decode(parts[1]);
        } catch (IllegalArgumentException e) {
            throw new Invalid("malformed");
        }
        // 상수 시간 비교
        if (!MessageDigest.isEqual(expected, given)) throw new Invalid("bad signature");
        JsonNode c;
        try {
            c = mapper.readTree(Base64.getUrlDecoder().decode(parts[0]));
        } catch (Exception e) {
            throw new Invalid("malformed");
        }
        if (!providerId.equals(c.path("aud").asString())) throw new Invalid("wrong audience");
        long exp = c.path("exp").asLong();
        if (exp <= now.getEpochSecond()) throw new Invalid("expired");
        String jti = c.path("jti").asString();
        used.values().removeIf(e -> e <= now.getEpochSecond());
        if (used.putIfAbsent(jti, exp) != null) throw new Invalid("already used");
        Set<String> fields = new HashSet<>();
        c.path("fields").forEach(f -> fields.add(f.asString()));
        return new Claims(jti, fields, c.path("rid").asString());
    }
}
