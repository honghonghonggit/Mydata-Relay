package dev.mydatarelay.relay.crypto;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

/** PEM 읽기와 서명 도우미. 알고리즘은 RSA + SHA-256(RS256) 하나로 고정한다. */
public final class Keys {
    private Keys() {
    }

    public static String b64u(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    public static byte[] unb64u(String s) {
        return Base64.getUrlDecoder().decode(s);
    }

    public static X509Certificate certFromPem(String pem) {
        try {
            return (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception e) {
            throw new IllegalArgumentException("bad certificate", e);
        }
    }

    public static X509Certificate certFromFile(Path p) {
        try {
            return certFromPem(Files.readString(p));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** PKCS#8 PEM(-----BEGIN PRIVATE KEY-----) 개인키. */
    public static PrivateKey privateKeyFromFile(Path p) {
        try {
            String pem = Files.readString(p).replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(pem)));
        } catch (Exception e) {
            throw new IllegalStateException("cannot read private key " + p, e);
        }
    }

    /** SHA-256 인증서 지문(base64url). RFC 8705의 x5t#S256 값. */
    public static String thumbprint(X509Certificate cert) {
        try {
            return b64u(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] sign(PrivateKey key, byte[] data) {
        try {
            Signature s = Signature.getInstance("SHA256withRSA");
            s.initSign(key);
            s.update(data);
            return s.sign();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static boolean verify(PublicKey key, byte[] data, byte[] sig) {
        try {
            Signature s = Signature.getInstance("SHA256withRSA");
            s.initVerify(key);
            s.update(data);
            return s.verify(sig);
        } catch (Exception e) {
            return false;
        }
    }
}
