import { compactDecrypt } from "jose";

// 개인키는 extractable:false 로 만들어 IndexedDB에 CryptoKey 객체째로 저장한다.
// 자바스크립트로도 키 바이트를 꺼낼 수 없지만, 같은 출처의 스크립트가 복호화 함수를 호출하는 것까지는 막지 못한다(XSS 한계).
const DB = "mydata-relay";
const STORE = "keys";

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

async function post(path: string, body: unknown): Promise<any> {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`${path} ${res.status}`);
  return res.json();
}

const $ = (id: string) => document.getElementById(id)!;

$("create").addEventListener("click", async () => {
  const pair = await crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    false, // 개인키 추출 불가. 공개키는 항상 내보낼 수 있다.
    ["encrypt", "decrypt"],
  );
  await saveKey(pair.privateKey);
  const publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const subject = await post("/api/subjects", { displayName: ($("name") as HTMLInputElement).value });
  await post(`/api/subjects/${subject.id}/keys`, { publicJwk: JSON.stringify(publicJwk) });
  $("subject-id").textContent = subject.id;
});

$("decrypt").addEventListener("click", async () => {
  const key = await loadKey();
  const out = $("result");
  if (!key) {
    out.textContent = "이 브라우저에는 개인키가 없습니다.";
    return;
  }
  try {
    const jwe = ($("jwe") as HTMLTextAreaElement).value.trim();
    const { plaintext } = await compactDecrypt(jwe, key);
    out.textContent = new TextDecoder().decode(plaintext);
  } catch (e) {
    out.textContent = "복호화 실패: " + (e as Error).message;
  }
});
