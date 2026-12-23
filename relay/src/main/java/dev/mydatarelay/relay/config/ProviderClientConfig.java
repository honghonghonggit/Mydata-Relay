package dev.mydatarelay.relay.config;

import java.net.http.HttpClient;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

/** relay → 기관 호출용 클라이언트. relay 인증서로 mTLS를 하고, 기관이 멈춰도 요청이 매달리지 않도록 시간 제한을 둔다. */
@Configuration
public class ProviderClientConfig {
    @Bean
    RestClient providerClient(SslBundles bundles,
                              @Value("${relay.provider.connect-timeout-ms:2000}") long connectMs,
                              @Value("${relay.provider.read-timeout-ms:5000}") long readMs) {
        HttpClient http = HttpClient.newBuilder().sslContext(bundles.getBundle("relay").createSslContext())
                .connectTimeout(Duration.ofMillis(connectMs)).build();
        JdkClientHttpRequestFactory f = new JdkClientHttpRequestFactory(http);
        f.setReadTimeout(Duration.ofMillis(readMs));
        return RestClient.builder().requestFactory(f).build();
    }
}
