package dev.mydatarelay.provider;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * relay가 발급한 일회용 토큰 검증. 형식: base64url(claims JSON) "." base64url(RSA-SHA256 서명).
 * 확인 순서: 서명(relay 공개키) → 기관 일치(aud) → 만료 → 인증서 묶음(cnf, RFC 8705) → 1회용(jti).
 * 1회용 판정은 맨 마지막에 해서, 다른 이유로 거절된 토큰이 소모되지 않게 한다.
 * 사용한 jti는 만료까지 메모리에 기억한다(재시작하면 사라진다. 한계로 문서화).
 */
public class TokenVerifier {
    public record Claims(String jti, Set<String> fields, String requestId) {
    }

    public static class Invalid extends Exception {
        public Invalid(String m) {
            super(m);
        }
    }

    private final java.util.Set<String> disabled;
    private final PublicKey relayKey;
    private final String providerId;
    private final JsonMapper mapper = JsonMapper.builder().build();
    private final ConcurrentHashMap<String, Long> used = new ConcurrentHashMap<>();

    public TokenVerifier(PublicKey relayKey, String providerId) {
        this(relayKey, providerId, java.util.Set.of());
    }

    /** disabled: 평가 전용으로 끈 방어(D2 인증서 묶음, D3 1회용, D7 대상 기관). 기본은 빈 집합. */
    public TokenVerifier(PublicKey relayKey, String providerId, java.util.Set<String> disabled) {
        this.disabled = disabled;
        this.relayKey = relayKey;
        this.providerId = providerId;
    }

    /** presentedThumbprint: 이번 TLS 연결에서 클라이언트가 제시한 인증서의 SHA-256 지문(base64url). */
    public Claims verifyAndConsume(String token, String presentedThumbprint, Instant now) throws Invalid {
        String[] parts = token == null ? new String[0] : token.split("\\.");
        if (parts.length != 2) throw new Invalid("malformed");
        byte[] sig;
        try {
            sig = Keys.unb64u(parts[1]);
        } catch (IllegalArgumentException e) {
            throw new Invalid("malformed");
        }
        if (!Keys.verify(relayKey, parts[0].getBytes(StandardCharsets.US_ASCII), sig)) throw new Invalid("bad signature");
        JsonNode c;
        try {
            c = mapper.readTree(Keys.unb64u(parts[0]));
        } catch (Exception e) {
            throw new Invalid("malformed");
        }
        if (!disabled.contains("D7") && !providerId.equals(c.path("aud").asString())) throw new Invalid("wrong audience");
        long exp = c.path("exp").asLong();
        if (exp <= now.getEpochSecond()) throw new Invalid("expired");
        String bound = c.path("cnf").path("x5t#S256").asString();
        if (!disabled.contains("D2") && (bound.isEmpty() || presentedThumbprint == null || !bound.equals(presentedThumbprint)))
            throw new Invalid("token is bound to another certificate");
        String jti = c.path("jti").asString();
        used.values().removeIf(e -> e <= now.getEpochSecond());
        if (!disabled.contains("D3") && used.putIfAbsent(jti, exp) != null) throw new Invalid("already used");
        Set<String> fields = new HashSet<>();
        c.path("fields").forEach(f -> fields.add(f.asString()));
        return new Claims(jti, fields, c.path("rid").asString());
    }
}
