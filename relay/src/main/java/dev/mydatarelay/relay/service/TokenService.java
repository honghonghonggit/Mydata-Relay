package dev.mydatarelay.relay.service;

import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.Collection;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/** 기관 전용 일회용 토큰 발급. 대리인에게는 절대 건네지 않고 relay가 기관 호출에만 쓴다. */
@Service
public class TokenService {
    private final JdbcClient jdbc;
    private final byte[] secret;
    private final long ttl;

    public TokenService(JdbcClient jdbc, @Value("${relay.token-secret}") String secret,
                        @Value("${relay.token-ttl-seconds}") long ttl) {
        this.jdbc = jdbc;
        this.secret = secret.getBytes(StandardCharsets.UTF_8);
        this.ttl = ttl;
    }

    public String issue(UUID requestId, String providerId, Collection<String> fields) {
        UUID jti = UUID.randomUUID();
        OffsetDateTime exp = OffsetDateTime.now().plusSeconds(ttl);
        jdbc.sql("INSERT INTO issued_token (jti, transfer_request_id, provider_id, expires_at) VALUES (?,?,?,?)")
                .params(jti, requestId, providerId, exp).update();
        var f = String.join(",", fields.stream().map(s -> "\"" + s + "\"").toList());
        String claims = "{\"jti\":\"" + jti + "\",\"aud\":\"" + providerId + "\",\"rid\":\"" + requestId
                + "\",\"fields\":[" + f + "],\"exp\":" + exp.toEpochSecond() + "}";
        String body = Base64.getUrlEncoder().withoutPadding().encodeToString(claims.getBytes(StandardCharsets.UTF_8));
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return body + "." + Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(mac.doFinal(body.getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
