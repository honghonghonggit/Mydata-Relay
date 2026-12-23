package dev.mydatarelay.relay.api;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 정보주체 화면용 조회. 1~5단계에서는 가짜 로그인이라 subjectId를 그대로 믿는다(문서화된 한계).
 * 전송 내역에는 상태와 항목 이름만 있고 정보 내용은 없다(relay는 내용을 저장하지 않는다).
 */
@RestController
public class SubjectViewController {
    private final JdbcClient jdbc;

    public SubjectViewController(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/api/agents")
    public List<Map<String, Object>> agents() {
        return jdbc.sql("SELECT id, name FROM agent ORDER BY created_at DESC LIMIT 50").query().listOfRows();
    }

    @GetMapping("/api/providers")
    public List<Map<String, Object>> providers() {
        return jdbc.sql("SELECT id, name, sector FROM provider ORDER BY id").query().listOfRows();
    }

    @GetMapping("/api/delegations")
    public List<Map<String, Object>> delegations(@RequestParam UUID subjectId) {
        return jdbc.sql("""
                SELECT d.id, d.agent_id AS "agentId", a.name AS "agentName", d.provider_id AS "providerId", d.purpose,
                       d.expires_at AS "expiresAt", d.revoked_at AS "revokedAt",
                       (SELECT string_agg(field, ',' ORDER BY field) FROM delegation_item i WHERE i.delegation_id = d.id) AS fields
                FROM delegation d JOIN agent a ON a.id = d.agent_id
                WHERE d.subject_id = ? ORDER BY d.created_at DESC LIMIT 100""").param(subjectId).query().listOfRows();
    }

    @GetMapping("/api/me/transfers")
    public List<Map<String, Object>> transfers(@RequestParam UUID subjectId) {
        return jdbc.sql("""
                SELECT t.id, t.delegation_id AS "delegationId", d.provider_id AS "providerId", t.fields, t.status,
                       t.reject_reason AS "reason", t.created_at AS "createdAt", t.completed_at AS "completedAt"
                FROM transfer_request t JOIN delegation d ON d.id = t.delegation_id
                WHERE d.subject_id = ? ORDER BY t.created_at DESC LIMIT 100""").param(subjectId).query().listOfRows();
    }
}
