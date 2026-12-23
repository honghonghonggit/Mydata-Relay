package dev.mydatarelay.relay.audit;

import dev.mydatarelay.relay.config.Defenses;
import dev.mydatarelay.relay.crypto.Keys;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 위변조를 탐지하는 감사 로그.
 * - 각 기록은 앞 기록의 해시를 포함한다(해시 연결). 중간 수정, 삭제, 순서 변경은 해시가 맞지 않아 드러난다.
 * - 주기적으로 (마지막 번호, 마지막 해시)를 relay 개인키로 서명해 DB 밖 파일에 쌓는다(앵커).
 *   DB 전체를 다시 계산해 만들어도 앵커와 맞지 않고, 끝부분 삭제도 앵커 번호보다 짧아져서 드러난다.
 * - 한계: 막는 게 아니라 탐지한다. 마지막 앵커 이후의 기록은 보호가 약하다.
 * - 개인정보 원문은 넣지 않는다. 정보주체 식별자는 HMAC한 값만 남긴다.
 */
@Service
public class AuditService {
    public static final String GENESIS = "0".repeat(64);
    private static final long LOCK_KEY = 7001L;

    public record Report(boolean ok, long checkedEvents, int anchorsChecked, List<String> problems) {
    }

    private record Row(long seq, String type, String subjectRef, String detail, String prevHash, String hash,
                       OffsetDateTime createdAt) {
    }

    private final JdbcClient jdbc;
    private final Defenses defenses;
    private final byte[] hmacKey;
    private final Path anchorFile;
    private final PrivateKey signingKey;
    private final PublicKey verifyKey;
    private final JsonMapper json = JsonMapper.builder().build();

    public AuditService(JdbcClient jdbc, Defenses defenses, @Value("${relay.audit-hmac-key}") String hmacKey,
                        @Value("${relay.anchor-dir}") String anchorDir, @Value("${relay.cert-dir}") String certDir) {
        this.jdbc = jdbc;
        this.defenses = defenses;
        this.hmacKey = hmacKey.getBytes(StandardCharsets.UTF_8);
        this.anchorFile = Path.of(anchorDir, "anchors.jsonl");
        this.signingKey = Keys.privateKeyFromFile(Path.of(certDir, "relay-key.pem"));
        this.verifyKey = Keys.certFromFile(Path.of(certDir, "relay.pem")).getPublicKey();
    }

    /** 정보주체 식별자를 HMAC으로 가린다. null이면 null. */
    public String ref(UUID subjectId) {
        if (subjectId == null) return null;
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacKey, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(subjectId.toString().getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** 기록 추가. 어드바이저리 락으로 한 번에 하나씩만 이어 붙여 해시 연결이 갈라지지 않게 한다. */
    @Transactional
    public void append(String type, UUID subjectId, Map<String, Object> detail) {
        if (defenses.off("AUDIT")) return; // 평가 전용(부하 측정에서 감사 로그 비용을 분리). 운영에서는 설정하지 않는다.
        jdbc.sql("SELECT pg_advisory_xact_lock(?)").param(LOCK_KEY).query().singleRow();
        Row last = jdbc.sql("SELECT seq, event_type, subject_ref, detail, prev_hash, hash, created_at FROM audit_event ORDER BY seq DESC LIMIT 1")
                .query((rs, n) -> row(rs)).optional().orElse(null);
        long seq = last == null ? 1 : last.seq() + 1;
        String prev = last == null ? GENESIS : last.hash();
        OffsetDateTime at = OffsetDateTime.now().truncatedTo(ChronoUnit.MICROS);
        String ref = ref(subjectId);
        String d = json.writeValueAsString(new LinkedHashMap<>(detail));
        String hash = hash(prev, seq, type, ref, d, at);
        jdbc.sql("INSERT INTO audit_event (seq, event_type, subject_ref, detail, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?)")
                .params(seq, type, ref, d, prev, hash, at).update();
    }

    static String hash(String prev, long seq, String type, String ref, String detail, OffsetDateTime at) {
        long micros = at.toEpochSecond() * 1_000_000L + at.getNano() / 1000;
        String in = String.join("\n", prev, Long.toString(seq), type, ref == null ? "" : ref, detail, Long.toString(micros));
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(in.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** 마지막 기록의 해시를 서명해 DB 밖 파일에 덧붙인다. 새 기록이 없으면 건너뛴다. */
    public synchronized boolean anchor() {
        Row last = jdbc.sql("SELECT seq, event_type, subject_ref, detail, prev_hash, hash, created_at FROM audit_event ORDER BY seq DESC LIMIT 1")
                .query((rs, n) -> row(rs)).optional().orElse(null);
        if (last == null) return false;
        Long prevAnchored = jdbc.sql("SELECT max(last_seq) FROM audit_anchor").query(Long.class).optional().orElse(null);
        if (prevAnchored != null && prevAnchored >= last.seq()) return false;
        String at = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
        String sig = Keys.b64u(Keys.sign(signingKey, (last.seq() + "|" + last.hash() + "|" + at).getBytes(StandardCharsets.UTF_8)));
        Map<String, Object> line = new LinkedHashMap<>();
        line.put("lastSeq", last.seq());
        line.put("lastHash", last.hash());
        line.put("createdAt", at);
        line.put("signature", sig);
        try {
            Files.createDirectories(anchorFile.getParent());
            Files.writeString(anchorFile, json.writeValueAsString(line) + "\n",
                    java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
        } catch (java.io.IOException e) {
            throw new IllegalStateException("cannot write anchor", e);
        }
        // DB 사본은 조회 편의용이다. 검증의 기준은 DB 밖 파일이다.
        jdbc.sql("INSERT INTO audit_anchor (last_seq, last_hash, signature) VALUES (?,?,?)").params(last.seq(), last.hash(), sig).update();
        return true;
    }

    public Report verify() {
        List<String> problems = new ArrayList<>();
        List<Row> rows = jdbc.sql("SELECT seq, event_type, subject_ref, detail, prev_hash, hash, created_at FROM audit_event ORDER BY seq")
                .query((rs, n) -> row(rs)).list();
        String prev = GENESIS;
        long expectSeq = 1;
        java.util.Map<Long, String> hashBySeq = new java.util.HashMap<>();
        boolean chain = !defenses.off("D10A"); // 평가 전용 스위치: 끄면 해시 연결을 보지 않는다
        for (Row r : rows) {
            if (!chain) {
                hashBySeq.put(r.seq(), r.hash());
                continue;
            }
            if (r.seq() != expectSeq) problems.add("순번이 이어지지 않음: 기대 " + expectSeq + ", 실제 " + r.seq());
            expectSeq = r.seq() + 1;
            if (!r.prevHash().equals(prev)) problems.add("seq " + r.seq() + ": 앞 기록과 연결이 끊김");
            String h = hash(r.prevHash(), r.seq(), r.type(), r.subjectRef(), r.detail(), r.createdAt());
            if (!h.equals(r.hash())) problems.add("seq " + r.seq() + ": 내용이 해시와 맞지 않음(수정됨)");
            hashBySeq.put(r.seq(), r.hash());
            prev = r.hash();
        }
        int anchors = 0;
        long max = rows.isEmpty() ? 0 : rows.get(rows.size() - 1).seq();
        if (!defenses.off("D10B") && Files.exists(anchorFile)) {
            try {
                for (String line : Files.readAllLines(anchorFile)) {
                    if (line.isBlank()) continue;
                    anchors++;
                    JsonNode a = json.readTree(line);
                    long seq = a.path("lastSeq").asLong();
                    String h = a.path("lastHash").asString();
                    String sigInput = seq + "|" + h + "|" + a.path("createdAt").asString();
                    if (!Keys.verify(verifyKey, sigInput.getBytes(StandardCharsets.UTF_8), Keys.unb64u(a.path("signature").asString()))) {
                        problems.add("앵커 서명이 올바르지 않음(seq " + seq + ")");
                        continue;
                    }
                    if (max < seq) problems.add("앵커 seq " + seq + "까지 있어야 하는데 끝이 " + max + " (끝부분 삭제)");
                    else if (!h.equals(hashBySeq.get(seq))) problems.add("앵커 seq " + seq + "의 해시와 DB가 다름(앵커 이전 기록이 다시 쓰임)");
                }
            } catch (java.io.IOException e) {
                problems.add("앵커 파일을 읽을 수 없음");
            }
        }
        return new Report(problems.isEmpty(), rows.size(), anchors, problems);
    }

    private static Row row(java.sql.ResultSet rs) throws java.sql.SQLException {
        return new Row(rs.getLong("seq"), rs.getString("event_type"), rs.getString("subject_ref"), rs.getString("detail"),
                rs.getString("prev_hash"), rs.getString("hash"), rs.getObject("created_at", OffsetDateTime.class));
    }
}
