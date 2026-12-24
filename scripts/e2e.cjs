// 전체 흐름 점검: 화면에서 위임·철회하고, 브라우저에서만 내용이 보이고, 감사 로그 변조가 탐지된다.
// 전제: certs/ 생성, PostgreSQL, relay(8443), provider-mock(8444), web(npm run dev, 5173) 실행 중.
// 실행: node scripts/e2e.cjs   (프로젝트 루트에서. 실행 전에 DB 데이터와 앵커 파일을 비운다)
const { execFileSync, execSync } = require("node:child_process");
const { chromium } = require("playwright");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "..");
const WEB = process.env.WEB_URL || "http://localhost:5173";
const RELAY_LOG = process.env.RELAY_LOG || "/tmp/relay.log";
const PSQL = process.env.E2E_PSQL || "psql -h localhost -U relay -d relay -At";
const env = { ...process.env, PGPASSWORD: process.env.PGPASSWORD || "relay" };
let failed = 0;

const sh = (cmd) => execSync(cmd, { cwd: ROOT, env, encoding: "utf8" });
const psql = (sql) => execFileSync("sh", ["-c", `${PSQL} -c "$SQL"`], { cwd: ROOT, env: { ...env, SQL: sql }, encoding: "utf8" });
const agent = (...args) => {
  try {
    return JSON.parse(execFileSync("python3", ["agent-mock/agent.py", ...args], { cwd: ROOT, encoding: "utf8" }));
  } catch (e) {
    return JSON.parse(e.stdout); // 종료 코드가 0이 아니어도(거절) 출력은 JSON이다
  }
};
const curlJson = (args) => JSON.parse(sh(`curl -s --cacert certs/ca.pem --cert certs/admin.pem --key certs/admin-key.pem ${args}`));
function check(name, cond, extra = "") {
  console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  " + extra : ""}`);
  if (!cond) failed++;
}

(async () => {
  // 0. 초기화: 데이터를 비우고 앵커 파일을 새로 시작한다
  psql("TRUNCATE audit_anchor, audit_event, issued_token, transfer_request, delegation_item, delegation, agent_agreement, agent, subject_key, subject CASCADE");
  const anchorFile = path.join(ROOT, "relay", "anchors", "anchors.jsonl");
  if (fs.existsSync(anchorFile)) fs.writeFileSync(anchorFile, "");

  // DEMO_VIDEO=폴더 를 주면 천천히 움직이며 화면을 녹화한다(시연 영상용)
  const video = process.env.DEMO_VIDEO;
  const browser = await chromium.launch({ slowMo: video ? 700 : 0 });
  const size = { width: 1100, height: 800 };
  const ctx = await browser.newContext({ viewport: size, ...(video ? { deviceScaleFactor: 2, recordVideo: { dir: video, size } } : {}) });
  const page = await ctx.newPage();
  await page.goto(WEB);

  // 1. 정보주체: 브라우저에서 키를 만들고 공개키만 등록
  await page.click("#create");
  await page.waitForFunction(() => document.getElementById("subject-id").textContent !== "(없음)");
  const subjectId = await page.textContent("#subject-id");
  check("브라우저에서 정보주체 생성과 키 등록", /^[0-9a-f-]{36}$/.test(subjectId));
  const keyRow = psql("SELECT public_jwk FROM subject_key").trim();
  check("서버에는 공개키만 있다(개인키 성분 d 없음)", keyRow.includes('"n"') && !keyRow.includes('"d"'));

  // 2. 대리인 등록과 위임
  const reg = agent("register", "--agreements", "sec-a:balance:5,sec-a:holdings:5,sec-a:trades:5");
  check("대리인 등록", reg.status === 201);
  await page.click("#reload");
  await page.waitForSelector(`#agent option[value="${reg.id}"]`, { state: "attached" });
  await page.selectOption("#agent", reg.id);
  await page.selectOption("#provider", "sec-a");
  await page.uncheck('#fields input[value="profile"]');
  await page.click("#delegate");
  const del = { id: await page.getAttribute("#delegations button[data-revoke]", "data-revoke") };
  check("위임 생성", !!del.id);

  // 3. 정상 요구 → 암호문만 돌아온다
  const ok = agent("request", "--delegation", del.id, "--provider", "sec-a", "--fields", "balance,holdings");
  check("정상 요구 201 COMPLETED", ok.httpStatus === 201 && ok.body.status === "COMPLETED");
  const jwe = ok.body.payload.jwe;
  check("대리인이 받은 응답에 평문 값이 없다", !JSON.stringify(ok).includes('"value"') && jwe.split(".").length === 5);

  // 4. 정보주체 브라우저에서만 열린다
  await page.fill("#jwe", JSON.stringify(ok)); // 대리인이 받은 응답 전체를 붙여 넣는다
  await page.click("#decrypt");
  await page.waitForFunction(() => document.getElementById("result").textContent.length > 0);
  const text = await page.textContent("#result");
  let plain = {};
  try { plain = JSON.parse(text); } catch { /* 실패 메시지면 아래 check가 잡는다 */ }
  const values = (plain.records || []).map((r) => String(r.value));
  check("정보주체 브라우저에서 복호화됨", values.length === 2, text.slice(0, 80));

  const other = await (await browser.newContext()).newPage();
  await other.goto(WEB);
  await other.fill("#jwe", jwe);
  await other.click("#decrypt");
  await other.waitForFunction(() => document.getElementById("result").textContent.length > 0);
  check("개인키가 없는 브라우저는 열 수 없다", (await other.textContent("#result")).includes("개인키가 없습니다"));
  await other.click("#create");
  await other.waitForFunction(() => document.getElementById("subject-id").textContent !== "(없음)");
  await other.click("#decrypt");
  await other.waitForFunction(() => document.getElementById("result").textContent.includes("복호화 실패"));
  check("다른 정보주체의 키로도 열 수 없다", true);

  // 5. relay 쪽에 평문이 남지 않았다
  const dump = psql("SELECT row_to_json(t) FROM (SELECT * FROM audit_event) t; SELECT row_to_json(t) FROM (SELECT * FROM transfer_request) t; SELECT row_to_json(t) FROM (SELECT * FROM issued_token) t;");
  fs.writeFileSync("/tmp/e2e-dump.txt", dump);
  const leaked = values.some((v) => {
    try { execSync(`grep -qw ${v} /tmp/e2e-dump.txt ${RELAY_LOG}`); return true; } catch { return false; }
  });
  check("DB와 relay 로그에 평문 값이 없다", !leaked);

  // 6. 거절 경로
  const n = Date.now();
  const dup = agent("request", "--delegation", del.id, "--provider", "sec-a", "--fields", "balance", "--nonce", "dup" + n);
  const dup2 = agent("request", "--delegation", del.id, "--provider", "sec-a", "--fields", "balance", "--nonce", "dup" + n);
  check("같은 nonce 재전송은 거절", dup.httpStatus === 201 && dup2.body.reason === "DUPLICATE_NONCE");
  const f = agent("request", "--delegation", del.id, "--provider", "sec-a", "--fields", "trades");
  check("위임하지 않은 항목은 거절", f.body.reason === "FIELD_NOT_DELEGATED");
  const sig = agent("request", "--delegation", del.id, "--provider", "sec-a", "--fields", "balance", "--no-signature");
  check("본문 서명이 없으면 거절", sig.httpStatus === 403 && sig.body.reason === "BAD_SIGNATURE");
  const nocert = agent("request", "--delegation", del.id, "--provider", "sec-a", "--fields", "balance", "--no-cert");
  check("인증서 없이는 401", nocert.httpStatus === 401);
  await page.click("#delegations button[data-revoke]");
  await page.waitForFunction(() => document.querySelector("#delegations tbody").textContent.includes("철회됨"));
  const after = agent("request", "--delegation", del.id, "--provider", "sec-a", "--fields", "balance");
  check("화면에서 철회한 뒤 요구는 거절", after.httpStatus === 403 && after.body.reason === "DELEGATION_REVOKED");
  await page.click("#reload");
  await page.waitForFunction(() => document.querySelector("#transfers tbody").textContent.includes("DELEGATION_REVOKED"));
  const list = await page.textContent("#transfers tbody");
  check("전송 내역에 완료와 거절이 보이고 값은 없다", list.includes("COMPLETED") && !values.some((v) => list.includes(v)));
  if (video) await page.screenshot({ path: path.join(video, "screen.png"), fullPage: true });
  await page.locator("#attacks").scrollIntoViewIfNeeded();
  check("공격 비교 결과표가 보인다", (await page.locator("#compare tbody tr").count()) === 12 && (await page.locator("#ablation tbody tr").count()) === 11);
  const noAdmin = sh("curl -s -o /dev/null -w '%{http_code}' --cacert certs/ca.pem --cert certs/agent.pem --key certs/agent-key.pem https://localhost:8443/admin/audit/verify");
  check("대리인 인증서로는 관리자 경로 403", noAdmin === "403");

  // 7. 감사 로그: 정상일 때 통과, 변조하면 탐지
  const v1 = curlJson("https://localhost:8443/admin/audit/verify");
  check("감사 로그 검증 통과", v1.ok === true && v1.checkedEvents > 5, `events=${v1.checkedEvents}`);
  curlJson("-X POST https://localhost:8443/admin/audit/anchor");
  const v2 = curlJson("https://localhost:8443/admin/audit/verify");
  check("앵커 기록 후에도 통과", v2.ok === true && v2.anchorsChecked >= 1, `anchors=${v2.anchorsChecked}`);

  const seq = psql("SELECT seq FROM audit_event WHERE event_type='TRANSFER_REJECTED' ORDER BY seq LIMIT 1").trim();
  const original = psql(`SELECT detail FROM audit_event WHERE seq=${seq}`).trim();
  psql(`UPDATE audit_event SET detail = replace(detail, 'DUPLICATE_NONCE', 'NONE') WHERE seq=${seq}`);
  const bad = curlJson("https://localhost:8443/admin/audit/verify");
  check("기록 한 줄 수정은 탐지된다", bad.ok === false && bad.problems.some((p) => p.includes(`seq ${seq}`)), JSON.stringify(bad.problems).slice(0, 100));
  psql(`UPDATE audit_event SET detail = $$${original}$$ WHERE seq=${seq}`);
  const back = curlJson("https://localhost:8443/admin/audit/verify");
  check("원래대로 되돌리면 다시 통과", back.ok === true);

  await ctx.close();
  await browser.close();
  console.log(failed === 0 ? "\n전부 통과" : `\n실패 ${failed}건`);
  process.exit(failed === 0 ? 0 : 1);
})().catch((e) => { console.error(e); process.exit(2); });
