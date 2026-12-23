package dev.mydatarelay.relay.service;

import dev.mydatarelay.relay.crypto.Keys;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/**
 * 기관 전용 일회용 토큰 발급. 대리인에게는 절대 건네지 않고 relay가 기관 호출에만 쓴다.
 * 형식: base64url(claims JSON) "." base64url(RSA-SHA256 서명). relay 개인키로 서명한다.
 * claims: jti(1회용 번호), aud(기관), rid(전송요구 번호), fields(허용 항목), exp(만료, epoch초),
 *         cnf.x5t#S256(이 토큰을 제시할 수 있는 인증서 지문, RFC 8705). 훔쳐도 다른 인증서로는 못 쓴다.
 */
@Service
public class TokenService {
    private final JdbcClient jdbc;
    private final PrivateKey signingKey;
    private final String certThumbprint;
    private final long ttl;

    public TokenService(JdbcClient jdbc, @Value("${relay.cert-dir}") String certDir,
                        @Value("${relay.token-ttl-seconds}") long ttl) {
        this.jdbc = jdbc;
        this.signingKey = Keys.privateKeyFromFile(Path.of(certDir, "relay-key.pem"));
        this.certThumbprint = Keys.thumbprint(Keys.certFromFile(Path.of(certDir, "relay.pem")));
        this.ttl = ttl;
    }

    public String issue(UUID requestId, String providerId, Collection<String> fields) {
        return issue(requestId, providerId, fields, true);
    }

    /** persist=false는 평가용 "유출된 토큰" 훅이 쓴다(전송요구 행이 없어 issued_token에 기록하지 않음). */
    public String issue(UUID requestId, String providerId, Collection<String> fields, boolean persist) {
        UUID jti = UUID.randomUUID();
        OffsetDateTime exp = OffsetDateTime.now().plusSeconds(ttl);
        if (persist) jdbc.sql("INSERT INTO issued_token (jti, transfer_request_id, provider_id, expires_at) VALUES (?,?,?,?)")
                .params(jti, requestId, providerId, exp).update();
        // 항목 이름은 위임 생성 때 ^[a-z][a-z_]*$ 로 검증된 값이라 JSON 문자열에 그대로 넣어도 안전하다.
        var f = String.join(",", fields.stream().sorted().map(s -> "\"" + s + "\"").toList());
        String claims = "{\"jti\":\"" + jti + "\",\"aud\":\"" + providerId + "\",\"rid\":\"" + requestId
                + "\",\"fields\":[" + f + "],\"exp\":" + exp.toEpochSecond()
                + ",\"cnf\":{\"x5t#S256\":\"" + certThumbprint + "\"}}";
        String body = Keys.b64u(claims.getBytes(StandardCharsets.UTF_8));
        return body + "." + Keys.b64u(Keys.sign(signingKey, body.getBytes(StandardCharsets.US_ASCII)));
    }
}
