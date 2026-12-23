package dev.mydatarelay.provider;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class TokenVerifierTest {
    private KeyPair relay;
    private final Instant now = Instant.parse("2027-01-01T00:00:00Z");

    @BeforeEach
    void keys() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        relay = g.generateKeyPair();
    }

    private String token(String jti, String aud, long exp, String thumb) {
        String claims = "{\"jti\":\"" + jti + "\",\"aud\":\"" + aud + "\",\"rid\":\"r1\",\"fields\":[\"balance\"],\"exp\":" + exp
                + ",\"cnf\":{\"x5t#S256\":\"" + thumb + "\"}}";
        String body = Keys.b64u(claims.getBytes(StandardCharsets.UTF_8));
        return body + "." + Keys.b64u(Keys.sign(relay.getPrivate(), body.getBytes(StandardCharsets.US_ASCII)));
    }

    private TokenVerifier verifier() {
        return new TokenVerifier(relay.getPublic(), "sec-a");
    }

    @Test
    void acceptsValidToken() throws Exception {
        var c = verifier().verifyAndConsume(token("j1", "sec-a", now.getEpochSecond() + 60, "T"), "T", now);
        assertThat(c.fields()).containsExactly("balance");
    }

    @Test
    void rejectsReuse() throws Exception {
        var v = verifier();
        String t = token("j1", "sec-a", now.getEpochSecond() + 60, "T");
        v.verifyAndConsume(t, "T", now);
        assertThatThrownBy(() -> v.verifyAndConsume(t, "T", now)).hasMessage("already used");
    }

    @Test
    void rejectsOtherCertificateAndKeepsTokenUsable() throws Exception {
        var v = verifier();
        String t = token("j1", "sec-a", now.getEpochSecond() + 60, "T");
        assertThatThrownBy(() -> v.verifyAndConsume(t, "OTHER", now)).hasMessageContaining("bound to another");
        // 도둑이 먼저 시도해도 정상 사용자의 토큰이 소모되지 않는다.
        assertThat(v.verifyAndConsume(t, "T", now).jti()).isEqualTo("j1");
    }

    @Test
    void rejectsWrongAudienceExpiredAndForgedSignature() throws Exception {
        var v = verifier();
        assertThatThrownBy(() -> v.verifyAndConsume(token("a", "pub-b", now.getEpochSecond() + 60, "T"), "T", now))
                .hasMessage("wrong audience");
        assertThatThrownBy(() -> v.verifyAndConsume(token("b", "sec-a", now.getEpochSecond(), "T"), "T", now))
                .hasMessage("expired");
        String t = token("c", "sec-a", now.getEpochSecond() + 60, "T");
        String forged = t.substring(0, t.length() - 4) + "AAAA";
        assertThatThrownBy(() -> v.verifyAndConsume(forged, "T", now)).hasMessage("bad signature");
    }
}
