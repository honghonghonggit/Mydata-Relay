import { defineConfig } from "vite";

// 개발용: 브라우저는 vite 서버(5173)만 보고, /api 는 relay(HTTPS 8443)로 넘긴다.
// 개발 CA를 시스템이 신뢰하지 않으므로 secure:false 를 쓴다(개발 전용).
export default defineConfig({
  server: {
    port: 5173,
    allowedHosts: [".app.github.dev"], // GitHub Codespaces가 붙이는 주소
    proxy: { "/api": { target: "https://localhost:8443", secure: false } },
  },
});
