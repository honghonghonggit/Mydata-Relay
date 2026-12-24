import { compactDecrypt } from "jose";

// 개인키는 extractable:false 로 만들어 IndexedDB에 CryptoKey 객체째로 저장한다.
// 자바스크립트로도 키 바이트를 꺼낼 수 없지만, 같은 출처의 스크립트가 복호화 함수를 호출하는 것까지는 막지 못한다(XSS 한계).
const DB = "mydata-relay";
const STORE = "keys";
const FIELDS: Record<string, string[]> = {
  "sec-a": ["balance", "holdings", "trades", "profile"],
  "pub-b": ["income", "insurance", "profile"],
};

const FIELD_NAMES: Record<string, string> = {
  balance: "잔고", holdings: "보유종목", trades: "거래내역", profile: "기본정보", income: "소득", insurance: "보험",
};
const REASONS: Record<string, string> = {
  DELEGATION_NOT_FOUND: "없는 위임", DELEGATION_OTHER_AGENT: "다른 대리인의 위임", DELEGATION_REVOKED: "철회한 위임", DELEGATION_EXPIRED: "기간이 지난 위임",
  PROVIDER_MISMATCH: "맡기지 않은 기관", FIELD_NOT_DELEGATED: "맡기지 않은 항목", FIELD_NOT_AGREED: "기관과 협의하지 않은 항목", NO_FIELDS: "항목이 비어 있음",
  DUPLICATE_NONCE: "이미 보낸 요청을 다시 보냄", RATE_LIMITED: "호출 한도 초과", BAD_SIGNATURE: "서명이 맞지 않음", NO_SUBJECT_KEY: "등록된 공개키 없음",
  REVOKED_IN_FLIGHT: "처리하는 사이 철회함", PROVIDER_REFUSED: "기관이 거절", PROVIDER_RESPONSE_INVALID: "기관 응답 오류", PROVIDER_TIMEOUT: "기관 응답 없음", PROVIDER_UNREACHABLE: "기관에 연결 안 됨",
};
const STATUS: Record<string, [string, string]> = {
  COMPLETED: ["전달됨", ""], REJECTED: ["거절", "no"], REVOKED: ["철회로 중단", "no"], FAILED: ["실패", "no"],
};
let providerNames: Record<string, string> = {};

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function saveKey(key: CryptoKey): Promise<void> {
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    tx.objectStore(STORE).put(key, "private");
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}
async function loadKey(): Promise<CryptoKey | undefined> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const req = db.transaction(STORE).objectStore(STORE).get("private");
    req.onsuccess = () => resolve(req.result as CryptoKey | undefined);
    req.onerror = () => reject(req.error);
  });
}

async function api(method: string, path: string, body?: unknown): Promise<any> {
  const res = await fetch(path, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`${method} ${path} ${res.status}`);
  return res.status === 204 ? null : res.json();
}

const $ = (id: string) => document.getElementById(id)!;
const esc = (s: unknown) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
let subjectId = localStorage.getItem("subjectId") || "";

const names = (fields: unknown) => String(fields ?? "").split(",").filter(Boolean).map((f) => FIELD_NAMES[f.trim()] ?? f).join(", ");
const when = (iso: string, second?: "2-digit") =>
  new Date(iso).toLocaleString("ko-KR", { month: "long", day: "numeric", hour: "2-digit", minute: "2-digit", second, hourCycle: "h23" });
const provider = (id: string) => providerNames[id] ?? id;

function showSubject() {
  $("subject-id").textContent = subjectId || "(없음)";
}

async function refresh() {
  const agents = await api("GET", "/api/agents");
  const agentSel = $("agent") as HTMLSelectElement;
  const curAgent = agentSel.value;
  agentSel.innerHTML = agents.map((a: any) => `<option value="${esc(a.id)}">${esc(a.name)} (${esc(a.id).slice(0, 8)})</option>`).join("");
  if (agents.some((a: any) => a.id === curAgent)) agentSel.value = curAgent;
  const providers = await api("GET", "/api/providers");
  providerNames = Object.fromEntries(providers.map((p: any) => [p.id, String(p.name).replace("(합성)", "")]));
  const sel = $("provider") as HTMLSelectElement;
  const cur = sel.value;
  sel.innerHTML = providers.map((p: any) => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.id)})</option>`).join("");
  if (cur) sel.value = cur;
  else renderFields(); // 처음 한 번만. 새로고침해도 고른 항목은 그대로 둔다
  if (!subjectId) return;
  const ds = await api("GET", `/api/delegations?subjectId=${subjectId}`);
  $("delegations").querySelector("tbody")!.innerHTML = ds.map((d: any) => {
    const state = d.revokedAt ? "철회됨" : new Date(d.expiresAt) < new Date() ? "만료" : "유효";
    const on = state === "유효";
    return `<tr><td><div class="grant ${on ? "" : "off"}">
      <div class="t"><span>${esc(provider(d.providerId))}의 ${esc(names(d.fields))}</span><span class="tag ${on ? "" : "no"}">${state}</span></div>
      ${on ? `<button class="danger" data-revoke="${esc(d.id)}">철회</button>` : "<span></span>"}
      <div class="d">${esc(d.agentName)}에게 · ${esc(d.purpose)} · ${esc(when(d.expiresAt))}까지</div>
      <div class="id">위임 id <code>${esc(d.id)}</code><button class="quiet" data-copy="${esc(d.id)}">복사</button></div>
    </div></td></tr>`;
  }).join("");
  const ts = await api("GET", `/api/me/transfers?subjectId=${subjectId}`);
  $("transfers").querySelector("tbody")!.innerHTML = ts.map((t: any) => {
    const [label, cls] = STATUS[t.status] ?? ["처리 중", "wait"];
    const why = t.reason ? `<small class="why">${esc(REASONS[t.reason] ?? "")}</small>` : "";
    return `<tr><td>${esc(when(t.createdAt, "2-digit"))}</td><td>${esc(provider(t.providerId))}<small>${esc(names(t.fields))}</small></td>
      <td><span class="tag ${cls}">${label}</span>${why}<small>${esc(t.reason || t.status)}</small></td></tr>`;
  }).join("");
}

function renderFields() {
  const p = ($("provider") as HTMLSelectElement).value;
  $("fields").innerHTML = "<legend>이 항목만</legend>" + (FIELDS[p] || []).map((f) =>
    `<label class="chip"><input type="checkbox" value="${f}" ${f === "trades" ? "" : "checked"} />${FIELD_NAMES[f]}</label>`).join("");
}

$("provider").addEventListener("change", renderFields);
$("reload").addEventListener("click", () => refresh().catch((e) => ($("msg").textContent = String(e))));

$("create").addEventListener("click", async () => {
  const pair = await crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    false, // 개인키 추출 불가. 공개키는 항상 내보낼 수 있다.
    ["encrypt", "decrypt"],
  );
  await saveKey(pair.privateKey);
  const publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const subject = await api("POST", "/api/subjects", { displayName: ($("name") as HTMLInputElement).value });
  await api("POST", `/api/subjects/${subject.id}/keys`, { publicJwk: JSON.stringify(publicJwk) });
  subjectId = subject.id;
  localStorage.setItem("subjectId", subjectId);
  showSubject();
  await refresh();
});

$("delegate").addEventListener("click", async () => {
  try {
    const fields = Array.from($("fields").querySelectorAll("input:checked")).map((i) => (i as HTMLInputElement).value);
    const hours = Number(($("hours") as HTMLInputElement).value);
    await api("POST", "/api/delegations", {
      subjectId, agentId: ($("agent") as HTMLSelectElement).value, providerId: ($("provider") as HTMLSelectElement).value,
      purpose: ($("purpose") as HTMLInputElement).value, fields, expiresAt: new Date(Date.now() + hours * 3600e3).toISOString(),
    });
    $("msg").textContent = "위임을 만들었습니다.";
    await refresh();
  } catch (e) {
    $("msg").textContent = "실패: " + (e as Error).message;
  }
});

$("delegations").addEventListener("click", async (ev) => {
  const btn = ev.target as HTMLElement;
  if (btn.dataset.copy) {
    await navigator.clipboard.writeText(btn.dataset.copy);
    btn.textContent = "복사됨";
    return;
  }
  const id = btn.dataset.revoke;
  if (!id) return;
  await api("DELETE", `/api/delegations/${id}?subjectId=${subjectId}`);
  await refresh();
});

$("decrypt").addEventListener("click", async () => {
  const key = await loadKey();
  if (!key) return showFailure("이 브라우저에는 개인키가 없습니다.");
  try {
    let jwe = ($("jwe") as HTMLTextAreaElement).value.trim();
    if (jwe.startsWith("{")) {
      const j = JSON.parse(jwe);
      jwe = j?.body?.payload?.jwe ?? j?.payload?.jwe ?? j?.jwe ?? jwe;
    }
    const { plaintext } = await compactDecrypt(jwe, key);
    const data = JSON.parse(new TextDecoder().decode(plaintext));
    $("result").textContent = JSON.stringify(data, null, 2);
    $("raw").hidden = false;
    $("opened").className = "";
    $("opened").innerHTML = `<p class="from">${esc(provider(data.provider))}에서 온 정보 (합성 값)</p><dl>` + data.records.map((r: any) =>
      `<div><dt>${esc(FIELD_NAMES[r.field] ?? r.field)}</dt><dd>${esc(typeof r.value === "number" ? r.value.toLocaleString("ko-KR") : r.value)}</dd></div>`).join("") + "</dl>";
  } catch (e) {
    showFailure("복호화 실패: " + (e as Error).message);
  }
});

function showFailure(text: string) {
  $("result").textContent = text;
  $("raw").hidden = true;
  $("opened").className = "fail";
  $("opened").textContent = text;
}

// 공격 시연 결과 표 (web/public/results.csv, scripts/publish-results.py 가 만든다)
const ATTACKS: Record<string, string> = {
  T1: "요구 재전송", T2: "훔친 토큰 사용", T3: "쓴 토큰 재사용", T4a: "없는 위임으로 요구", T4b: "남의 위임으로 요구", T5: "위임하지 않은 항목 요구",
  T6a: "철회 뒤 요구", T6b: "철회와 동시에 요구", T7: "다른 기관에 토큰 사용", T8: "호출 한도 초과", T9: "중간에서 내용 열람", T10: "감사 로그 변조",
};
const DEFENSES: Record<string, string> = {
  D1: "재전송 검사", D2: "토큰의 인증서 묶음", D3: "토큰 1회용", D4: "대리인 일치", D5: "항목 범위", D6: "철회·만료", D7: "대상 기관",
  D8: "호출 한도", D9: "암호화", D10A: "해시 연결 검사", D10B: "앵커 검사",
};
async function loadAttacks() {
  const r = await fetch("/results.csv");
  if (!r.ok) return;
  const rows = (await r.text()).trim().split("\n").slice(1).map((l) => l.split(","));
  const systems = [...new Set(rows.map((x) => x[0]))];
  const cell = (s: string, a: string, us = "") => {
    const v = rows.find((x) => x[0] === s && x[1] === a)?.[4];
    const n = Number(v);
    const cls = v === undefined ? "" : n >= 50 ? "hit" : n === 0 ? "held" : "";
    return `<td class="n ${cls} ${us}">${v === undefined ? "-" : `${n}%`}</td>`;
  };
  const none = '<td class="n hit">탐지 기능 없음</td>'; // T10은 비교 대상에 탐지 장치가 아예 없다
  const main = Object.entries(ATTACKS).map(([a, name]) => `<tr><td>${name}</td>${a === "T10" ? none + none : cell("A", a) + cell("B", a)}${cell("C", a, "us")}</tr>`).join("");
  const offs = systems.filter((s) => s.startsWith("C-"));
  const ablation = offs.map((s) => `<tr><td>${esc(DEFENSES[s.slice(2)] ?? s)}</td>${Object.keys(ATTACKS).map((a) => cell(s, a)).join("")}</tr>`).join("");
  $("attacks").innerHTML = `<table id="compare"><thead><tr><th>공격</th><th class="n">스크래핑</th><th class="n">단순 토큰 API</th><th class="n us">Mydata-Relay</th></tr></thead><tbody>${main}</tbody></table>
    <p>감사 로그 변조는 고친 것을 탐지하지 못한 비율입니다. 자세한 해석은 docs/RESULTS.md에 있습니다.</p>
    <details><summary>Mydata-Relay에서 방어를 하나씩 끄면</summary><table id="ablation"><thead><tr><th>끈 방어</th>${Object.entries(ATTACKS).map(([a, n]) => `<th class="n" title="${n}">${a}</th>`).join("")}</tr></thead><tbody>${ablation}</tbody></table>
    <p>${Object.entries(ATTACKS).map(([a, n]) => `${a} ${n}`).join(", ")}</p></details>`;
}

showSubject();
refresh().catch(() => {});
loadAttacks().catch(() => {});
