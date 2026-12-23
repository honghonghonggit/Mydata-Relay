package dev.mydatarelay.relay.config;

import java.net.http.HttpClient;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

/** relay → 기관 호출용 클라이언트. relay 인증서로 mTLS를 한다. */
@Configuration
public class ProviderClientConfig {
    @Bean
    RestClient providerClient(SslBundles bundles) {
        HttpClient http = HttpClient.newBuilder().sslContext(bundles.getBundle("relay").createSslContext()).build();
        return RestClient.builder().requestFactory(new JdkClientHttpRequestFactory(http)).build();
    }
}
