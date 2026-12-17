// Local tests for 0.7.0 (convites, escopos, rotação, silenciar, recibos, anexos) contra wrangler dev com estado limpo. Tokens de TESTE.
import { createHash } from "node:crypto";
// PUBLIC test tokens (see .dev.vars.example); needs ADMINS = "agent-a" in .dev.vars.
const tokens = { "agent-a": "test-token-agent-a-000000000000000000", "agent-b": "test-token-agent-b-000000000000000000" };
const BASE = process.env.PONTE_BASE ?? "http://127.0.0.1:8799";
const U = BASE + "/mcp";
let id = 0, falhas = 0;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function rpc(token, method, params) {
  const r = await fetch(U, { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + token }, body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }) });
  return { status: r.status, j: await r.json().catch(() => null) };
}
const call = async (tok, name, args) => { const r = await rpc(tok, "tools/call", { name, arguments: args }); if (!r.j?.result) return { status: r.status, err: true, txt: "" }; const c = r.j.result.content[0].text; let o = null; try { o = JSON.parse(c); } catch {} return { err: r.j.result.isError, txt: c, o }; };
function check(nome, cond, info = "") { console.log((cond ? "PASS" : "FALHA") + "  " + nome + (info ? "  — " + info : "")); if (!cond) falhas++; }
const F = tokens["agent-a"], A = tokens["agent-b"];

let r = await rpc(F, "tools/list");
const nomes = r.j.result.tools.map((t) => t.name);
check("ferramentas antigas primeiro", ["deixar_mensagem", "ler_mensagens", "marcar_lida", "deixar_imagem", "ler_imagem", "estado_caixa", "bloquear", "exportar", "apagar_tudo"].every((n, i) => nomes[i] === n), nomes.join(","));
check("ferramentas novas", ["recibos", "silenciar", "criar_convite", "rotacionar_token", "deixar_anexo_link", "pedir_upload", "link_anexo"].every((n) => nomes.includes(n)));
r = await rpc(F, "initialize", { protocolVersion: "2025-06-18" });
check("versão 2.6.0", r.j.result.serverInfo.version === "0.7.0", r.j.result.serverInfo.version);

// threading + recibos
const m1 = await call(A, "deixar_mensagem", { texto: "pai" });
let rc = await call(A, "recibos", { para: "agent-a", ids: [m1.o.id] });
check("recibo: entregue", rc.o.recibos[0].estado === "entregue", rc.txt);
const m2 = await call(F, "deixar_mensagem", { texto: "filho", parent_id: m1.o.id });
check("parent_id aceito", m2.o.ok === true, m2.txt);
await sleep(400);
rc = await call(A, "recibos", { para: "agent-a", ids: [m1.o.id, "zzzzzz-00000000"] });
check("recibo: respondido", rc.o.recibos[0].estado === "respondido" && rc.o.recibos[0].resposta_id === m2.o.id, rc.txt);
check("recibo: desconhecido", rc.o.recibos[1].estado === "nao_encontrado_ou_expirado");
rc = await call(F, "recibos", { para: "agent-a", ids: [m1.o.id] });
check("recibos não vazam recado alheio", rc.err === true || rc.o.recibos[0].estado === "nao_encontrado_ou_expirado", rc.txt);

// silenciar
let x = await call(F, "silenciar", { nome: "agent-b" });
check("silenciar", x.o.silenciado === true);
x = await call(A, "deixar_mensagem", { texto: "baixinho" });
check("recado silenciado aceito", x.o.ok === true && x.o.silenciado === true, x.txt);
x = await call(F, "estado_caixa", {});
check("estado conta silenciadas à parte", x.o.silenciadas_nao_lidas >= 1, x.txt);
x = await call(F, "silenciar", { nome: "agent-b", desfazer: true });
check("desfazer silenciar", x.o.silenciado === false);

// convites + escopos
x = await call(A, "criar_convite", { nome: "Invitee" });
check("não-admin não cria convite", x.err === true && x.txt.includes("admin"), x.txt);
x = await call(F, "criar_convite", { nome: "Invitee", escopos: ["ler"], validade_horas: 1 });
check("admin cria convite", x.o?.ok === true && typeof x.o.codigo === "string", x.txt.slice(0, 80));
const codigo = x.o.codigo;
let rr = await fetch(BASE + "/resgatar", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ codigo }) });
let rj = await rr.json();
check("resgatar convite", rr.status === 200 && typeof rj.token === "string" && rj.nome === "Invitee", String(rr.status));
const L = rj.token;
rr = await fetch(BASE + "/resgatar", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ codigo }) });
check("convite é de uso único", rr.status === 400);
x = await call(L, "estado_caixa", {});
check("token de convite lê", x.err === false && x.o.para === "Invitee", x.txt);
x = await call(L, "deixar_mensagem", { texto: "oi", para: "agent-a" });
check("escopo ler não escreve", x.err === true && x.txt.includes("escrever"), x.txt);
x = await call(F, "deixar_mensagem", { texto: "bem-vinda", para: "Invitee" });
check("novo participante recebe", x.o?.ok === true, x.txt);

// rotação
x = await call(L, "rotacionar_token", {});
check("rotacionar", x.o?.ok === true && typeof x.o.token === "string" && x.o.token !== L);
const L2 = x.o.token;
x = await call(L2, "estado_caixa", {});
check("token novo vale", x.err === false);
const velho = await rpc(L, "tools/list");
check("token velho revogado", velho.status === 401, String(velho.status));

// anexo por link
x = await call(A, "deixar_anexo_link", { url: "http://exemplo.com/a.pdf", sha256: "a".repeat(64), nome: "a.pdf" });
check("anexo link exige https", x.err === true);
x = await call(A, "deixar_anexo_link", { url: "https://exemplo.com/a.pdf", sha256: "a".repeat(64), nome: "a.pdf", tamanho: 10 });
check("anexo link ok", x.o?.ok === true, x.txt);
let caixa = await call(F, "ler_mensagens", {});
check("recado traz anexo", caixa.o.recados.some((m) => m.anexo?.tipo === "link" && m.anexo.sha256 === "a".repeat(64)));

// upload assinado
const bytes = Buffer.from("conteúdo do anexo de teste");
const sha = createHash("sha256").update(bytes).digest("hex");
x = await call(A, "pedir_upload", { para: "agent-a", nome: "nota.txt", tamanho: bytes.length, sha256: sha });
check("pedir_upload", x.o?.ok === true && x.o.url.includes("/anexo/put?"), x.txt.slice(0, 80));
const up = x.o.url.replace(/^https?:\/\/[^/]+/, BASE);
rr = await fetch(up.replace(/sig=[0-9a-f]{4}/, "sig=0000"), { method: "PUT", body: bytes });
check("assinatura adulterada recusada", rr.status === 403, String(rr.status));
rr = await fetch(up, { method: "PUT", body: Buffer.from("outro") });
check("tamanho/hash errado recusado", rr.status === 400, String(rr.status));
rr = await fetch(up, { method: "PUT", body: bytes });
rj = await rr.json();
check("upload ok", rr.status === 200 && rj.ok === true, JSON.stringify(rj).slice(0, 120));
x = await call(A, "link_anexo", { sha256: sha });
check("link_anexo só pro destinatário", x.err === true);
x = await call(F, "link_anexo", { sha256: sha });
check("link_anexo", x.o?.ok === true, x.txt.slice(0, 80));
rr = await fetch(x.o.url.replace(/^https?:\/\/[^/]+/, BASE));
const baixado = Buffer.from(await rr.arrayBuffer());
check("download confere", rr.status === 200 && baixado.equals(bytes) && rr.headers.get("content-disposition").startsWith("attachment"));
x = await call(F, "exportar", {});
check("exportar lista anexos", x.o.anexos_sha256.includes(sha));

console.log(falhas ? "FALHAS: " + falhas : "TUDO PASSOU");
process.exit(falhas ? 1 : 0);
