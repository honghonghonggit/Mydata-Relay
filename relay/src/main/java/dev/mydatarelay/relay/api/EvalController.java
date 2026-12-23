package dev.mydatarelay.relay.api;

import dev.mydatarelay.relay.service.TokenService;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * 평가 전용 훅(relay.eval.enabled=true 일 때만 존재). "토큰이 이미 유출된 상황"을 재현하려고
 * 기관용 토큰을 하나 만들어 호출자에게 준다. 실제 흐름에서는 토큰이 relay 밖으로 나가지 않는다.
 * 이 토큰으로 정보주체 데이터를 만들어내는 것은 아니며(요구 번호도 임의), 기관이 토큰을 받아들이는지만 본다.
 */
@RestController
@ConditionalOnProperty(name = "relay.eval.enabled", havingValue = "true")
public class EvalController {
    public record Req(String providerId, List<String> fields) {
    }

    private final TokenService tokens;

    public EvalController(TokenService tokens) {
        this.tokens = tokens;
    }

    @PostMapping("/eval/tokens")
    public Map<String, String> leak(@RequestBody Req r) {
        UUID rid = UUID.randomUUID();
        return Map.of("requestId", rid.toString(), "token", tokens.issue(rid, r.providerId(), r.fields(), false));
    }
}
