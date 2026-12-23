package dev.mydatarelay.relay.config;

import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * 평가 전용: 방어를 하나씩 끄는 스위치(docs/EVALUATION.md 2절). 기본값은 빈 목록, 즉 전부 켜짐.
 * 운영에서는 설정하지 않는다. 이름: D1 nonce, D4 대리인 일치, D5 항목 범위, D6 철회·만료,
 * D8 호출 한도, D10A 해시 연결, D10B 앵커. (D2, D3, D7, D9는 기관 쪽 스위치)
 */
@Component
public class Defenses {
    private final Set<String> disabled;

    public Defenses(@Value("${relay.eval.disabled-defenses:}") String csv) {
        this.disabled = Arrays.stream(csv.split(",")).map(String::trim).filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }

    public boolean off(String name) {
        return disabled.contains(name);
    }

    public Set<String> disabled() {
        return disabled;
    }
}
