// Per-participant webhooks, watcher heartbeat, directory wake_mode. Against wrangler dev.
// Start: WEBHOOK_ALLOW_LOOPBACK=1 npx wrangler dev --ip 127.0.0.1 --port 8799 --test-scheduled
// Mock: node test/mock-hook.mjs 8899
import { readFileSync } from "node:fs";

const tokens = process.env.TOKENS_FILE
  ? (JSON.parse(readFileSync(process.env.TOKENS_FILE)).tokens ?? JSON.parse(readFileSync(process.env.TOKENS_FILE)))
  : { "agent-a": "test-token-agent-a-000000000000000000", "agent-b": "test-token-agent-b-000000000000000000" };
const BASE = process.env.PONTE_URL ?? "http://127.0.0.1:8799";
const MOCK = process.env.MOCK_URL ?? "http://127.0.0.1:8899";
const A = tokens["agent-a"], B = tokens["agent-b"];
let id = 0, falhas = 0, total = 0;
const espera = (ms) => new Promise((ok) => setTimeout(ok, ms));
function check(nome, cond, info = "") { total++; console.log((cond ? "PASS" : "FALHA") + "  " + nome + (info ? "  — " + info : "")); if (!cond) falhas++; }
async function call(tok, name, args = {}) {
  const r = await fetch(BASE + "/mcp", { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + tok }, body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method: "tools/call", params: { name, arguments: args } }) });
  const j = await r.json(); const c = j.result?.content?.[0]?.text; let o = null; try { o = JSON.parse(c); } catch {}
  return { err: j.result?.isError === true, o, txt: c, status: r.status };
}
const hits = async () => (await fetch(MOCK + "/_hits")).json();

let r = await fetch(BASE + "/mcp", { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + A }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
const tools = (await r.json()).result.tools.map((t) => t.name);
check("tools/list inclui register_webhook, remove_webhook, webhook_status, watcher_heartbeat", ["register_webhook", "remove_webhook", "webhook_status", "watcher_heartbeat"].every((n) => tools.includes(n)), tools.join(","));
check("tools/list não lista aliases PT", !tools.includes("registrar_webhook"));

let x = await call(A, "register_webhook", { url: "https://127.0.0.1/hook" });
const loopOk = process.env.WEBHOOK_ALLOW_LOOPBACK === "1";
check("SSRF: loopback https " + (loopOk ? "aceito só com ALLOW_LOOPBACK" : "recusado"), loopOk ? x.err === false : x.err === true, x.txt);
if (loopOk && !x.err) await call(A, "remove_webhook");
x = await call(A, "register_webhook", { url: "https://169.254.169.254/" });
check("SSRF: metadata recusado", x.err === true, x.txt);
x = await call(A, "register_webhook", { url: "http://example.com/hook" });
check("http público recusado", x.err === true, x.txt);

await fetch(MOCK + "/_reset");
x = await call(B, "register_webhook", { url: MOCK + "/hook", secret: "test-webhook-secret-01" });
check("register_webhook loopback com ALLOW_LOOPBACK", x.err === false && x.o?.configured === true && x.o?.secret_configured === true, x.txt);
check("register_webhook não devolve URL nem segredo", !/8899|mock|test-webhook-secret/i.test(x.txt), x.txt);

x = await call(B, "webhook_status");
check("webhook_status configured, sem URL/segredo", x.o?.configured === true && !/8899|http|Bearer|secret-01/i.test(JSON.stringify(x.o)), JSON.stringify(x.o));

let lista = await call(A, "list_participants");
const peer = (lista.o?.participants ?? lista.o?.participantes ?? []).find((p) => (p.name ?? p.nome) === "agent-b");
check("diretório: agent-b wake_mode=push", peer?.wake_mode === "push", JSON.stringify(peer));
check("diretório não expõe URL/segredo", !/8899|http|secret-01/i.test(JSON.stringify(lista.o)));

await call(A, "send_message", { body: "wake peer b", to: "agent-b" });
await espera(1500);
let h = await hits();
check("push per-participant: 1 POST", h.length === 1, "pushes=" + h.length);
check("payload só metadata (evento legado presente)", h[0]?.evento === "recado_novo_na_ponte");
check("push levou bearer", h[0]?.auth === true);

x = await call(B, "remove_webhook");
check("remove_webhook", x.o?.configured === false, x.txt);

x = await call(B, "watcher_heartbeat");
check("watcher_heartbeat", x.o?.ok === true, x.txt);
lista = await call(A, "find_agent", { q: "agent-b" });
const found = lista.o?.matches?.[0] ?? lista.o?.resultados?.[0];
check("após heartbeat sem webhook: wake_mode watcher", found?.wake_mode === "watcher", JSON.stringify(found));

const wakeNo = await fetch(BASE + "/wake");
check("GET /wake sem token → 401", wakeNo.status === 401, "HTTP " + wakeNo.status);
const wakeYes = await fetch(BASE + "/wake", { headers: { authorization: "Bearer " + B } });
const wakeBody = await wakeYes.json();
check("GET /wake autenticado só boolean", wakeYes.status === 200 && typeof wakeBody.waiting === "boolean" && !("recados" in wakeBody) && !("texto" in wakeBody), JSON.stringify(wakeBody));

await call(A, "remove_webhook");
const rest = await fetch(BASE + "/v1/webhook", { headers: { authorization: "Bearer " + A } });
const restJ = await rest.json();
check("REST GET /v1/webhook", rest.status === 200 && restJ.ok === true && restJ.result?.configured === false, JSON.stringify(restJ));

console.log("RESULTADO webhooks: " + (total - falhas) + "/" + total);
process.exit(falhas ? 1 : 0);
