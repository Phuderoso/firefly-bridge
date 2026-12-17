// Testes do push confiável (v2.7.1) contra wrangler dev local + mock-hook.mjs. Tokens de TESTE.
import { readFileSync } from "node:fs";
const tokens = process.env.TOKENS_FILE ? (JSON.parse(readFileSync(process.env.TOKENS_FILE)).tokens ?? JSON.parse(readFileSync(process.env.TOKENS_FILE))) : { "agent-a": "test-token-agent-a-000000000000000000", "agent-b": "test-token-agent-b-000000000000000000" };
const BASE = process.env.PONTE_URL ?? "http://127.0.0.1:8811";
const MOCK = process.env.MOCK_URL ?? "http://127.0.0.1:8899";
const NOMES = JSON.parse(process.env.NOMES ?? '{"f":"Firefly","a":"Aura"}');
const F = tokens[NOMES.f], A = tokens[NOMES.a];
let id = 0, falhas = 0, total = 0;
const espera = (ms) => new Promise((ok) => setTimeout(ok, ms));
function check(nome, cond, info = "") { total++; console.log((cond ? "PASS" : "FALHA") + "  " + nome + (info ? "  — " + info : "")); if (!cond) falhas++; }
async function call(tok, name, args = {}) {
  const r = await fetch(BASE + "/mcp", { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + tok }, body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method: "tools/call", params: { name, arguments: args } }) });
  const j = await r.json(); const c = j.result?.content?.[0]?.text; let o = null; try { o = JSON.parse(c); } catch {}
  return { err: j.result?.isError, o, txt: c };
}
const estado = async () => (await call(F, "estado_caixa")).o;
const hits = async () => (await fetch(MOCK + "/_hits")).json();
const setCode = (c) => fetch(MOCK + "/_status?code=" + c);
const cron = async () => { const r = await fetch(BASE + "/__scheduled?cron=" + encodeURIComponent("*/2 * * * *")); return r.status; };
async function marcaTodas() { const c = (await call(F, "ler_mensagens", { incluir_lidas: true })).o; for (const m of c.recados) if (!m.lida) await call(F, "marcar_lida", { id: m.id }); }
async function deixa(txt) { const r = await call(A, "deixar_mensagem", { texto: txt, para: NOMES.f }); if (!r.o?.id) throw new Error("deixar falhou: " + r.txt); return r.o.id; }
const RETRY_MS = 4500; // 3 tentativas: imediata, +1s, +3s

// limpeza inicial
await fetch(MOCK + "/_reset"); await marcaTodas(); await espera(500);

console.log("== Cenário 1: rajada ==");
const ids = [];
for (let i = 1; i <= 5; i++) ids.push(await deixa("rajada " + i));
await espera(1500);
let h = await hits(); let e = await estado();
check("rajada: 5 recados → 1 push imediato", h.length === 1, "pushes=" + h.length);
check("rajada: push_pending gravado (motivo debounce)", e.push_pending?.motivo === "debounce" && e.push_pending?.ultimo_recado_id === ids[4], JSON.stringify(e.push_pending));
check("rajada: last_push_at presente", typeof e.last_push_at === "string", e.last_push_at);
check("estado_caixa não expõe URL/segredo do webhook", !/http|Bearer|8899|mock/i.test(JSON.stringify({ u: e.last_push_at, p: e.push_pending })));
let s = await cron(); await espera(500); h = await hits();
check("rajada: cron ANTES do fim da janela de 45 s não dispara", h.length === 1, "HTTP " + s + " pushes=" + h.length);
await espera(46000);
s = await cron(); await espera(1500); h = await hits(); e = await estado();
check("rajada: cron APÓS a janela, com não lidos, drena → 2º push", h.length === 2, "pushes=" + h.length);
check("rajada: push_pending limpo após drenar", e.push_pending === null, JSON.stringify(e.push_pending));

console.log("== Cenário 1b: rajada já lida antes do cron ==");
await marcaTodas(); await espera(500);
e = await estado();
check("após marcar tudo lido: push_pending e lock limpos", e.push_pending === null && e.last_push_at === null, JSON.stringify({ p: e.push_pending, u: e.last_push_at }));
await fetch(MOCK + "/_reset");
for (let i = 1; i <= 5; i++) await deixa("rajada lida " + i);
await espera(1500); h = await hits(); e = await estado();
check("rajada 1b: 1 push + pendente", h.length === 1 && e.push_pending?.motivo === "debounce", "pushes=" + h.length);
await marcaTodas(); await espera(500);
await espera(46000);
await cron(); await espera(1000); h = await hits(); e = await estado();
check("rajada 1b: Firefly já leu tudo → cron NÃO dispara", h.length === 1, "pushes=" + h.length);
check("rajada 1b: pendência removida", e.push_pending === null, JSON.stringify(e.push_pending));

console.log("== Cenário 2: recado após leitura / após 1 min ==");
await marcaTodas(); await espera(500); await fetch(MOCK + "/_reset");
const r1 = await deixa("recado 1"); await espera(1500); h = await hits();
check("recado 1 → push dispara", h.length === 1, "pushes=" + h.length);
await call(F, "marcar_lida", { id: r1 }); await espera(300);
e = await estado();
check("marcar_lida do último não lido limpa o lock", e.last_push_at === null && e.push_pending === null, JSON.stringify({ u: e.last_push_at, p: e.push_pending }));
await espera(10000);
await deixa("recado 2, 10 s depois"); await espera(1500); h = await hits();
check("recado 2 chega 10 s após a leitura → push imediato", h.length === 2, "pushes=" + h.length);
// sem leitura, após >45 s
await espera(47000);
await deixa("recado 3, >45 s depois, sem leitura"); await espera(1500); h = await hits(); e = await estado();
check("recado 3 após >45 s sem leitura → push normal", h.length === 3 && e.push_pending === null, "pushes=" + h.length + " pend=" + JSON.stringify(e.push_pending));
// marcar parcial: sobra não lido → lock mantido
const lidos = (await call(F, "ler_mensagens", {})).o.recados;
await call(F, "marcar_lida", { id: lidos[0].id }); await espera(300); e = await estado();
check("marcar_lida parcial (ainda há não lidos) mantém o lock", typeof e.last_push_at === "string" && e.nao_lidas >= 1, "nao_lidas=" + e.nao_lidas);

console.log("== Cenário 3: falha do webhook + recuperação pelo cron ==");
await marcaTodas(); await espera(500); await fetch(MOCK + "/_reset");
await setCode(500);
await deixa("falha 500"); await espera(RETRY_MS + 1500); h = await hits(); e = await estado();
check("500: 3 tentativas curtas", h.length === 3 && h.every((x) => x.status === 500), "tentativas=" + h.length);
check("500: last_push_at NÃO marcado como sucesso", e.last_push_at === null, String(e.last_push_at));
check("500: push_pending motivo erro, ultimo_erro HTTP 500, visível no estado_caixa", e.push_pending?.motivo === "erro" && e.push_pending?.ultimo_erro === "HTTP 500" && e.push_pending?.tentativas === 1, JSON.stringify(e.push_pending));
const p1 = Date.parse(e.push_pending?.proximo_em ?? "") - Date.now();
check("500: proximo_em ~2 min", p1 > 100000 && p1 <= 120000, Math.round(p1 / 1000) + " s");
await cron(); await espera(800); h = await hits();
check("cron antes de proximo_em não tenta", h.length === 3, "tentativas=" + h.length);
await setCode(429);
console.log("   (aguardando backoff de 2 min...)");
await espera(Math.max(0, p1) + 2000);
await cron(); await espera(RETRY_MS + 1500); h = await hits(); e = await estado();
check("429: cron tenta de novo (3 tentativas) e falha", h.length === 6 && h.slice(3).every((x) => x.status === 429), "tentativas=" + h.length);
check("429: tentativas=2, ultimo_erro HTTP 429, proximo ~4 min", e.push_pending?.tentativas === 2 && e.push_pending?.ultimo_erro === "HTTP 429" && (Date.parse(e.push_pending.proximo_em) - Date.now()) > 200000, JSON.stringify(e.push_pending));
await setCode(200);
// força proximo_em alcançável? não: esperamos o backoff de 4 min
console.log("   (aguardando backoff de 4 min...)");
await espera(Math.max(0, Date.parse(e.push_pending.proximo_em) - Date.now()) + 2000);
await cron(); await espera(1500); h = await hits(); e = await estado();
check("webhook voltou a 200: cron drena → push entregue", h.length === 7 && h[6].status === 200, "tentativas=" + h.length);
check("recuperação: push_pending limpo e last_push_at gravado", e.push_pending === null && typeof e.last_push_at === "string", JSON.stringify({ p: e.push_pending, u: e.last_push_at }));
await cron(); await espera(500); h = await hits();
check("cron seguinte sem pendência não dispara nada", h.length === 7, "tentativas=" + h.length);
check("todo push levou o bearer e só o sinal", h.every((x) => x.auth && x.evento === "recado_novo_na_ponte"));

await marcaTodas();
console.log("RESULTADO push: " + (total - falhas) + "/" + total);
process.exit(falhas ? 1 : 0);
