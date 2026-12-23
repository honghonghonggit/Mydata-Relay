package dev.mydatarelay.relay.audit;

import java.util.Map;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/** 관리용 엔드포인트. 1~2단계에서는 인증이 없다(5단계 전에 관리자 인증서로 제한할 것). */
@RestController
@EnableScheduling
public class AuditController {
    private final AuditService audit;

    public AuditController(AuditService audit) {
        this.audit = audit;
    }

    @GetMapping("/admin/audit/verify")
    public AuditService.Report verify() {
        return audit.verify();
    }

    @PostMapping("/admin/audit/anchor")
    public Map<String, Object> anchor() {
        return Map.of("anchored", audit.anchor());
    }

    @Component
    static class AnchorJob {
        private final AuditService audit;

        AnchorJob(AuditService audit) {
            this.audit = audit;
        }

        @Scheduled(fixedDelayString = "#{${relay.anchor-interval-seconds} * 1000}")
        void run() {
            audit.anchor();
        }
    }
}
