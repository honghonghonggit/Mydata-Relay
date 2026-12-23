package dev.mydatarelay.relay.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.security.cert.X509Certificate;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * /admin/** 은 관리자 인증서(CN=admin, 개발 CA 서명)로 mTLS 접속한 경우에만 허용한다.
 * CA 서명 검증은 TLS 계층이 했고, 여기서는 주체 이름만 확인한다. 정보주체용 /api/** 는 가짜 로그인이라 열려 있다(문서화된 한계).
 */
@Component
public class AdminGuardFilter extends OncePerRequestFilter {
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith("/admin/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        var certs = (X509Certificate[]) req.getAttribute("jakarta.servlet.request.X509Certificate");
        if (certs == null || certs.length == 0 || !"CN=admin".equals(certs[0].getSubjectX500Principal().getName())) {
            res.setStatus(HttpServletResponse.SC_FORBIDDEN);
            res.setContentType("application/json");
            res.getWriter().write("{\"error\":\"admin certificate required\"}");
            return;
        }
        chain.doFilter(req, res);
    }
}
