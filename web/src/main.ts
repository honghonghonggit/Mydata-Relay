import { compactDecrypt } from "jose";

// 개인키는 extractable:false 로 만들어 IndexedDB에 CryptoKey 객체째로 저장한다.
// 자바스크립트로도 키 바이트를 꺼낼 수 없지만, 같은 출처의 스크립트가 복호화 함수를 호출하는 것까지는 막지 못한다(XSS 한계).
const DB = "mydata-relay";
const STORE = "keys";
const FIELDS: Record<string, string[]> = {
  "sec-a": ["balance", "holdings", "trades", "profile"],
  "pub-b": ["income", "insurance", "profile"],
};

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

function showSubject() {
  $("subject-id").textContent = subjectId || "(없음)";
}

async function refresh() {
  const agents = await api("GET", "/api/agents");
  $("agent").innerHTML = agents.map((a: any) => `<option value="${esc(a.id)}">${esc(a.name)} (${esc(a.id).slice(0, 8)})</option>`).join("");
  const providers = await api("GET", "/api/providers");
  const sel = $("provider") as HTMLSelectElement;
  const cur = sel.value;
  sel.innerHTML = providers.map((p: any) => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.id)})</option>`).join("");
  if (cur) sel.value = cur;
  renderFields();
  if (!subjectId) return;
  const ds = await api("GET", `/api/delegations?subjectId=${subjectId}`);
  $("delegations").querySelector("tbody")!.innerHTML = ds.map((d: any) => {
    const state = d.revokedAt ? "철회됨" : new Date(d.expiresAt) < new Date() ? "만료" : "유효";
    const btn = state === "유효" ? `<button data-revoke="${esc(d.id)}">철회</button>` : "";
    return `<tr><td>${esc(d.agentName)}</td><td>${esc(d.providerId)}</td><td>${esc(d.fields)}</td><td>${esc(d.purpose)}</td><td>${esc(d.expiresAt)}</td><td>${state}</td><td><code>${esc(d.id)}</code></td><td>${btn}</td></tr>`;
  }).join("");
  const ts = await api("GET", `/api/me/transfers?subjectId=${subjectId}`);
  $("transfers").querySelector("tbody")!.innerHTML = ts.map((t: any) =>
    `<tr><td>${esc(t.createdAt)}</td><td>${esc(t.providerId)}</td><td>${esc(t.fields)}</td><td>${esc(t.status)}</td><td>${esc(t.reason)}</td></tr>`).join("");
}

function renderFields() {
  const p = ($("provider") as HTMLSelectElement).value;
  $("fields").innerHTML = "<legend>항목</legend>" + (FIELDS[p] || []).map((f) =>
    `<label><input type="checkbox" value="${f}" ${f === "trades" ? "" : "checked"} /> ${f}</label> `).join("");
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
  const id = (ev.target as HTMLElement).dataset.revoke;
  if (!id) return;
  await api("DELETE", `/api/delegations/${id}?subjectId=${subjectId}`);
  await refresh();
});

$("decrypt").addEventListener("click", async () => {
  const key = await loadKey();
  const out = $("result");
  if (!key) {
    out.textContent = "이 브라우저에는 개인키가 없습니다.";
    return;
  }
  try {
    let jwe = ($("jwe") as HTMLTextAreaElement).value.trim();
    if (jwe.startsWith("{")) {
      const j = JSON.parse(jwe);
      jwe = j?.body?.payload?.jwe ?? j?.payload?.jwe ?? j?.jwe ?? jwe;
    }
    const { plaintext } = await compactDecrypt(jwe, key);
    out.textContent = JSON.stringify(JSON.parse(new TextDecoder().decode(plaintext)), null, 2);
  } catch (e) {
    out.textContent = "복호화 실패: " + (e as Error).message;
  }
});

// 공격 시연 결과 표 (web/public/results.csv, scripts/publish-results.py 가 만든다)
async function loadAttacks() {
  const r = await fetch("/results.csv");
  if (!r.ok) return;
  const rows = (await r.text()).trim().split("\n").slice(1).map((l) => l.split(","));
  const systems = [...new Set(rows.map((x) => x[0]))];
  const attacks = ["T1", "T2", "T3", "T4a", "T4b", "T5", "T6a", "T6b", "T7", "T8", "T9", "T10"];
  const cell = (s: string, a: string) => rows.find((x) => x[0] === s && x[1] === a)?.[4] ?? "-";
  let html = "<table><thead><tr><th>대상</th>" + attacks.map((a) => `<th>${a}</th>`).join("") + "</tr></thead><tbody>";
  for (const s of systems) html += `<tr><td>${esc(s)}</td>` + attacks.map((a) => {
    const v = cell(s, a);
    const cls = v === "-" ? "" : Number(v) >= 50 ? "bad" : Number(v) === 0 ? "good" : "";
    return `<td class="${cls}">${esc(v)}</td>`;
  }).join("") + "</tr>";
  $("attacks").innerHTML = html + "</tbody></table><p class='muted'>T10은 감사 로그 변조를 탐지하지 못한 비율입니다. 자세한 해석은 docs/RESULTS.md.</p>";
}

showSubject();
refresh().catch(() => {});
loadAttacks().catch(() => {});
