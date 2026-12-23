package dev.mydatarelay.relay.audit;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** 실제 PostgreSQL이 필요하다(RELAY_DB_URL, 기본 localhost:5432/relay)와 certs/ 폴더. DB가 없으면 건너뛴다. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@EnabledIf("dbAvailable")
class AuditServiceDbTest {
    static final Path ANCHORS;

    static {
        try {
            ANCHORS = Files.createTempDirectory("anchors");
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static String url() {
        return System.getenv().getOrDefault("RELAY_DB_URL", "jdbc:postgresql://localhost:5432/relay");
    }

    static boolean dbAvailable() {
        try (var c = DriverManager.getConnection(url(), System.getenv().getOrDefault("RELAY_DB_USER", "relay"),
                System.getenv().getOrDefault("RELAY_DB_PASSWORD", "relay"))) {
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("relay.anchor-dir", ANCHORS::toString);
        r.add("relay.anchor-interval-seconds", () -> "3600"); // 테스트 중 자동 앵커가 끼어들지 않게
    }

    @Autowired AuditService audit;
    @Autowired JdbcClient jdbc;

    @BeforeEach
    void clean() throws Exception {
        jdbc.sql("TRUNCATE audit_anchor, audit_event").update();
        Files.deleteIfExists(ANCHORS.resolve("anchors.jsonl"));
        for (int i = 1; i <= 5; i++) audit.append("TEST", UUID.randomUUID(), Map.of("n", i));
    }

    @Test
    void intactLogVerifies() {
        assertThat(audit.verify().ok()).isTrue();
    }

    @Test
    void detectsModifiedRecord() {
        jdbc.sql("UPDATE audit_event SET detail = '{\"n\":99}' WHERE seq = 3").update();
        assertThat(audit.verify().problems()).anyMatch(p -> p.contains("seq 3"));
    }

    @Test
    void detectsDeletedMiddleRecord() {
        jdbc.sql("DELETE FROM audit_event WHERE seq = 3").update();
        assertThat(audit.verify().ok()).isFalse();
    }

    @Test
    void detectsReorderedRecords() {
        jdbc.sql("UPDATE audit_event SET seq = 100 WHERE seq = 2").update();
        jdbc.sql("UPDATE audit_event SET seq = 2 WHERE seq = 3").update();
        jdbc.sql("UPDATE audit_event SET seq = 3 WHERE seq = 100").update();
        assertThat(audit.verify().ok()).isFalse();
    }

    @Test
    void detectsDeletedTailOnlyBecauseOfAnchor() {
        jdbc.sql("DELETE FROM audit_event WHERE seq > 3").update();
        // 앵커가 없으면 끝부분 삭제는 해시 연결만으로는 드러나지 않는다(한계). 앵커가 있으면 드러난다.
        assertThat(audit.verify().ok()).isTrue();
        jdbc.sql("TRUNCATE audit_anchor, audit_event").update();
        for (int i = 1; i <= 5; i++) audit.append("TEST", UUID.randomUUID(), Map.of("n", i));
        assertThat(audit.anchor()).isTrue();
        jdbc.sql("DELETE FROM audit_event WHERE seq > 3").update();
        assertThat(audit.verify().problems()).anyMatch(p -> p.contains("끝부분 삭제"));
    }

    @Test
    void detectsConsistentRewriteOfHistoryBeforeAnchor() {
        assertThat(audit.anchor()).isTrue();
        // 공격자가 2번을 바꾸고 3~5번의 해시를 모두 다시 계산해 연결을 맞춘다: 연결만 보면 정상이다.
        record R(long seq, String type, String ref, String detail, OffsetDateTime at) {
        }
        List<R> rows = jdbc.sql("SELECT seq, event_type, subject_ref, detail, created_at FROM audit_event ORDER BY seq")
                .query((rs, n) -> new R(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4),
                        rs.getObject(5, OffsetDateTime.class))).list();
        String prev = rows.get(0) == null ? AuditService.GENESIS : jdbc.sql("SELECT hash FROM audit_event WHERE seq=1").query(String.class).single();
        for (R r : rows.subList(1, rows.size())) {
            String detail = r.seq() == 2 ? "{\"n\":777}" : r.detail();
            String h = AuditService.hash(prev, r.seq(), r.type(), r.ref(), detail, r.at());
            jdbc.sql("UPDATE audit_event SET detail=?, prev_hash=?, hash=? WHERE seq=?").params(detail, prev, h, r.seq()).update();
            prev = h;
        }
        var report = audit.verify();
        assertThat(report.problems()).noneMatch(p -> p.contains("연결이 끊김") || p.contains("해시와 맞지 않음"));
        assertThat(report.problems()).anyMatch(p -> p.contains("앵커"));
    }
}
