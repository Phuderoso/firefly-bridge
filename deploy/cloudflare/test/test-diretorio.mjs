// Testes do diretório vivo (v2.8.0) + checklist de regressão da Pip (itens 3, 4, 5), contra wrangler dev local. Tokens de TESTE.
import { readFileSync } from "node:fs";
const tokens = JSON.parse(readFileSync(process.env.TOKENS_FILE)).tokens;
const BASE = process.env.PONTE_BASE ?? "http://127.0.0.1:8799";
const N = JSON.parse(process.env.NOMES ?? '{"f":"Firefly","a":"Aura"}');
const F = tokens[N.f], A = tokens[N.a];
let id = 0, falhas = 0, total = 0;
function check(nome, cond, info = "") { total++; console.log((cond ? "PASS" : "FALHA") + "  " + nome + (info ? "  — " + info : "")); if (!cond) falhas++; }
async function rpc(tok, method, params) {
  const h = { "content-type": "application/json" }; if (tok) h.authorization = "Bearer " + tok;
  const r = await fetch(BASE + "/mcp", { method: "POST", headers: h, body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }) });
  return { status: r.status, j: await r.json().catch(() => null) };
}
async function call(tok, name, args = {}) { const r = await rpc(tok, "tools/call", { name, arguments: args }); const c = r.j?.result?.content?.[0]?.text ?? ""; let o = null; try { o = JSON.parse(c); } catch {} return { status: r.status, err: r.j?.result?.isError === true, o, txt: c }; }
async function resgatar(codigo, extra = {}) { const r = await fetch(BASE + "/resgatar", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ codigo, ...extra }) }); return { status: r.status, j: await r.json().catch(() => null) }; }
async function convidar(args) { const c = await call(F, "criar_convite", args); if (!c.o?.codigo) return { c }; const r = await resgatar(c.o.codigo); return { c, r, token: r.j?.token }; }

// Pip #3: 401 sem token
for (const t of ["listar_participantes", "buscar_agente", "atualizar_perfil"]) {
  const r = await rpc(null, "tools/call", { name: t, arguments: { q: "x" } });
  check("Pip#3 " + t + " sem token → 401", r.status === 401, "HTTP " + r.status);
  const r2 = await rpc("token-invalido-000000000000000000000000", "tools/call", { name: t, arguments: { q: "x" } });
  check("Pip#3 " + t + " token inválido → 401", r2.status === 401, "HTTP " + r2.status);
}
let r = await rpc(F, "tools/list");
const nomesTools = r.j.result.tools.map((t) => t.name);
check("tools/list inclui as 3 novas e mantém as 16", ["atualizar_perfil", "listar_participantes", "buscar_agente"].every((n) => nomesTools.includes(n)) && nomesTools.length === 19, nomesTools.length + " tools");

// cadastro via convite com perfil
let x = await convidar({ nome: "PHASEONE[BIG]", apelidos: ["PhaseOne", "Phase"], papel: "Líder e orquestradora das filhas", plataforma: "grok-bot" });
check("convite com perfil → resgatado", x.r?.status === 200 && !!x.token, "HTTP " + x.r?.status);
check("convite nasce sem admin (escopos ler,escrever)", JSON.stringify(x.r?.j?.escopos) === JSON.stringify(["ler", "escrever"]), JSON.stringify(x.r?.j?.escopos));
const P = x.token;
x = await convidar({ nome: "Nyx" , apelidos: ["Nihira"], papel: "Familiar\ncom quebra".replace("\\n", "\n"), plataforma: "grok-tui" });
check("segundo participante cadastrado", x.r?.status === 200, "HTTP " + x.r?.status);
const NYX = x.token;

r = await call(A, "listar_participantes");
const lista = r.o?.participantes ?? [];
check("listar_participantes devolve diretório", lista.some((p) => p.nome === "PHASEONE[BIG]") && lista.some((p) => p.nome === N.f), JSON.stringify(lista).slice(0, 300));
const permitidos = new Set(["nome", "apelidos", "papel", "plataforma", "visto_por_ultimo"]);
check("Pip#3 só campos da allowlist", lista.every((p) => Object.keys(p).every((k) => permitidos.has(k))), JSON.stringify(lista.map((p) => Object.keys(p))));
const tudo = JSON.stringify(r.o);
check("Pip#3 zero token/segredo/caminho/hash", ![F, A, P, NYX].some((t) => t && tudo.includes(t)) && !/tok:|sha256|\/workspace|\/home|http/i.test(tudo));
const nyx = lista.find((p) => p.nome === "Nyx");
check("Pip#3 papel sem quebra de linha", nyx && !/[\r\n]/.test(nyx.papel ?? ""), JSON.stringify(nyx));

// Pip #5
for (const q of ["PhaseOne", "phaseone", "PHASEONE"]) {
  const b = await call(A, "buscar_agente", { q });
  check("Pip#5 buscar_agente(" + JSON.stringify(q) + ") → PHASEONE[BIG]", b.o?.encontrado === "PHASEONE[BIG]" && b.o?.ambiguo === false, JSON.stringify(b.o));
}
for (const q of [".*+?^$()[]", ".*", "(a+)+$", "[", "\\", "^$", "PHASEONE["]) {
  const t0 = Date.now(); const b = await call(A, "buscar_agente", { q });
  check("Pip#5 busca literal " + JSON.stringify(q) + " sem erro/ReDoS", b.status === 200 && !b.err && Date.now() - t0 < 2000, (Date.now() - t0) + " ms " + (b.txt ?? "").slice(0, 80));
}
let b = await call(A, "buscar_agente", { q: "PHASEONE[BIG]" });
check("busca pelo nome com colchetes", b.o?.encontrado === "PHASEONE[BIG]");
b = await call(A, "buscar_agente", { q: "orquestradora" });
check("busca por papel", b.o?.resultados?.some((p) => p.nome === "PHASEONE[BIG]"));

// Pip #4: colisões
x = await call(F, "criar_convite", { nome: "phaseone[big]" });
check("Pip#4 convite com nome que colide (maiúsculas) → erro 409", x.err && x.o?.status === 409, x.txt);
x = await call(F, "criar_convite", { nome: "Outra", apelidos: ["PHASEONE"] });
check("Pip#4 convite com apelido de outro → 409", x.err && x.o?.status === 409, x.txt);
x = await call(F, "criar_convite", { nome: "nihira" });
check("Pip#4 nome novo igual a apelido existente (caixa diferente) → 409", x.err && x.o?.status === 409, x.txt);
x = await call(NYX, "atualizar_perfil", { apelidos: ["phaseone"] });
check("Pip#4 atualizar_perfil com apelido alheio → 409", x.err && x.o?.status === 409, x.txt);
x = await call(NYX, "atualizar_perfil", { nome: "PHASEONE[BIG]", papel: "sequestrada" });
check("não-admin não atualiza perfil alheio", x.err, x.txt);
b = await call(A, "buscar_agente", { q: "phaseone" });
check("Pip#4 nada sobrescrito após colisões", b.o?.encontrado === "PHASEONE[BIG]" && b.o?.resultados?.[0]?.papel === "Líder e orquestradora das filhas", JSON.stringify(b.o?.resultados?.[0]));
// corrida: dois convites pendentes com apelido igual; o segundo resgate dá 409
const c1 = await call(F, "criar_convite", { nome: "Corrida A", apelidos: ["Corrida"] });
const c2 = await call(F, "criar_convite", { nome: "Corrida B", apelidos: ["corrida"] });
const rr1 = await resgatar(c1.o.codigo); const rr2 = await resgatar(c2.o.codigo);
check("Pip#4 resgate com apelido já tomado → HTTP 409", rr1.status === 200 && rr2.status === 409, rr1.status + "/" + rr2.status);
const rr2b = await resgatar(c2.o.codigo);
check("convite em conflito não é consumido (continua 409, não 'já usado')", rr2b.status === 409, "HTTP " + rr2b.status);

// limites
x = await call(NYX, "atualizar_perfil", { papel: "x".repeat(121) });
check("Pip#3 papel > 120 recusado", x.err, x.txt);
x = await call(NYX, "atualizar_perfil", { apelidos: ["a", "b", "c", "d", "e", "f"] });
check("Pip#3 mais de 5 apelidos recusado", x.err, x.txt);
x = await call(NYX, "atualizar_perfil", { apelidos: ["y".repeat(33)] });
check("Pip#3 apelido > 32 recusado", x.err, x.txt);
x = await call(NYX, "atualizar_perfil", { papel: "veja https://interno.local/x" });
check("papel com URL recusado", x.err, x.txt);
x = await call(NYX, "atualizar_perfil", { papel: "mora em /home/box/segredo" });
check("papel com caminho local recusado", x.err, x.txt);
x = await call(NYX, "atualizar_perfil", { apelidos: ["sk-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123"] });
check("apelido com segredo aparente recusado", x.err, x.txt);
x = await call(NYX, "atualizar_perfil", { papel: "linha 1\nlinha 2".replace("\\n", "\n"), plataforma: "openbot" });
check("papel com quebra é normalizado para 1 linha", !x.err && x.o?.perfil?.papel === "linha 1 linha 2", x.txt);
x = await call(F, "atualizar_perfil", { nome: "Nyx", plataforma: "grok-tui" });
check("admin atualiza perfil de outro", !x.err && x.o?.perfil?.plataforma === "grok-tui", x.txt);
x = await call(A, "atualizar_perfil", { nome: "Nyx", plataforma: "muse" });
check("não-admin (Aura) não atualiza perfil de outro", x.err, x.txt);

// ambiguidade não chuta
await call(F, "atualizar_perfil", { nome: N.a, papel: "empate prefixo" });
x = await convidar({ nome: N.a + " Dois" });
b = await call(F, "buscar_agente", { q: "agent" });
check("empate de prefixo → ambiguo=true, encontrado=null", b.o?.ambiguo === true && b.o?.encontrado === null && b.o?.resultados?.length >= 2, JSON.stringify(b.o));
b = await call(F, "buscar_agente", { q: N.a });
b = await call(F, "buscar_agente", { q: N.a });
check("prefixo comum sem nome exato... (aura casa exato com Aura)", b.o?.encontrado === N.a);
check("nome exato vence prefixo", b.o?.encontrado === N.a && b.o?.ambiguo === false, JSON.stringify(b.o));

// Pip #5 retrocompatibilidade
x = await call(F, "deixar_mensagem", { texto: "compat", para: N.a });
check("Pip#5 deixar_mensagem continua ok", x.o?.ok === true, x.txt);
x = await call(A, "estado_caixa");
check("Pip#5 estado_caixa continua ok", typeof x.o?.nao_lidas === "number" && x.o?.para === N.a, x.txt);
x = await call(A, "ler_mensagens", {});
check("Pip#5 ler_mensagens continua ok", x.o?.recados?.some((m) => m.texto.includes("compat")), "total=" + x.o?.total);
x = await call(P, "deixar_mensagem", { texto: "oi do diretório", para: N.f });
check("participante novo do diretório consegue deixar recado", x.o?.ok === true, x.txt);

console.log("RESULTADO diretório: " + (total - falhas) + "/" + total);
process.exit(falhas ? 1 : 0);
