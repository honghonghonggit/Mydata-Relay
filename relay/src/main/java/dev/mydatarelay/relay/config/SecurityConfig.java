package dev.mydatarelay.relay.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

/**
 * 1단계: 대리인 식별은 TLS 클라이언트 인증서(mTLS)를 AgentResolver가 직접 확인한다.
 * 정보주체 로그인은 가짜(주체 id만 사용)이며 인증 체계는 후속 단계에서 붙인다.
 */
@Configuration
public class SecurityConfig {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.csrf(c -> c.disable()).authorizeHttpRequests(a -> a.anyRequest().permitAll())
                .httpBasic(Customizer.withDefaults());
        return http.build();
    }
}
