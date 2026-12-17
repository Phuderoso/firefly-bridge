// Testes LOCAIS da v2.5.0 (roadmap) contra wrangler dev em 127.0.0.1:8799, com persistência limpa. Tokens de TESTE.
// PUBLIC test tokens (see .dev.vars.example). Run against: npx wrangler dev --ip 127.0.0.1 --port 8799 --persist-to <empty dir>
const tokens = { "agent-a": "test-token-agent-a-000000000000000000", "agent-b": "test-token-agent-b-000000000000000000" };
const U = process.env.PONTE_URL ?? "http://127.0.0.1:8799/mcp";
const UA = "firefly-bridge-test/0.6.0";
let id = 0, falhas = 0;
async function rpc(token, method, params) {
  const h = { "content-type": "application/json", "user-agent": UA, authorization: "Bearer " + token };
  const r = await fetch(U, { method: "POST", headers: h, body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }) });
  return { status: r.status, j: await r.json().catch(() => null) };
}
const call = async (tok, name, args) => { const r = await rpc(tok, "tools/call", { name, arguments: args }); const c = r.j.result.content[0].text; let o = null; try { o = JSON.parse(c); } catch {} return { err: r.j.result.isError, txt: c, o }; };
function check(nome, cond, info = "") { console.log((cond ? "PASS" : "FALHA") + "  " + nome + (info ? "  — " + info : "")); if (!cond) falhas++; }
const F = tokens["agent-a"], A = tokens["agent-b"];

let r = await rpc(F, "tools/list");
const nomes = r.j.result.tools.map((t) => t.name);
check("ferramentas antigas continuam (nomes EN canônicos)", ["send_message", "read_messages", "mark_read", "send_image", "read_image"].every((n) => nomes.includes(n)), nomes.join(","));
check("ferramentas novas", ["mailbox_status", "block", "export", "delete_all"].every((n) => nomes.includes(n)));
r = await rpc(F, "initialize", { protocolVersion: "2025-06-18" });
check("version 0.6+", /^0\.([6-9]|\d\d)\./.test(r.j.result.serverInfo.version), r.j.result.serverInfo.version);

let x = await call(F, "deixar_mensagem", { texto: "ttl 1 dia", ttl_dias: 1 });
const exp1 = Date.parse(x.o.expira) - Date.now();
check("ttl_dias=1 → expira ~1 dia", exp1 > 23 * 3600e3 && exp1 <= 24 * 3600e3 + 5e3, x.o.expira);
x = await call(F, "deixar_mensagem", { texto: "ttl 30", ttl_dias: 30 });
check("ttl_dias=30 → ~30 dias", Date.parse(x.o.expira) - Date.now() > 29 * 86400e3);
x = await call(F, "deixar_mensagem", { texto: "ttl ruim", ttl_dias: 3 });
check("ttl_dias=3 recusado", x.err === true, x.txt);
x = await call(F, "deixar_mensagem", { texto: "sem ttl" });
const exp7 = Date.parse(x.o.expira) - Date.now();
check("padrão continua 7 dias", exp7 > 6.9 * 86400e3 && exp7 <= 7 * 86400e3 + 5e3);
const idPai = x.o.id;

const a1 = await call(F, "deixar_mensagem", { texto: "idempotente", id_cliente: "abc-123" });
const a2 = await call(F, "deixar_mensagem", { texto: "idempotente", id_cliente: "abc-123" });
check("id_cliente repetido não duplica", a2.o.duplicado === true && a2.o.id === a1.o.id, JSON.stringify(a2.o));
x = await call(F, "deixar_mensagem", { texto: "x", id_cliente: "tem espaço" });
check("id_cliente inválido recusado", x.err === true);

x = await call(A, "deixar_mensagem", { texto: "resposta", responde_a: idPai, assunto: "sobre o ttl" });
check("responde_a + assunto aceitos", x.o.ok === true);
let caixaF = await call(F, "ler_mensagens", {});
const resp = caixaF.o.recados.find((m) => m.responde_a === idPai);
check("threading chega no recado", !!resp && resp.assunto === "sobre o ttl");
x = await call(A, "deixar_mensagem", { texto: "x", responde_a: "nao-e-id" });
check("responde_a inválido recusado", x.err === true);

x = await call(A, "estado_caixa", {});
check("estado_caixa sem conteúdo", x.o.nao_lidas === 4 && typeof x.o.mais_antiga_nao_lida === "string" && !("recados" in x.o) && "agent-a" in x.o.visto_por_ultimo, JSON.stringify(x.o));
check("presença registrada", typeof x.o.visto_por_ultimo["agent-a"] === "string");

x = await call(A, "bloquear", { nome: "agent-a" });
check("agent-b blocks agent-a", x.o.bloqueado === true);
x = await call(F, "deixar_mensagem", { texto: "bloqueada?" });
check("recado bloqueado é recusado", x.err === true, x.txt);
x = await call(A, "bloquear", { nome: "agent-a", desfazer: true });
x = await call(F, "deixar_mensagem", { texto: "desbloqueada" });
check("desbloqueio volta a aceitar", x.o.ok === true);
x = await call(A, "bloquear", { nome: "Ninguem" });
check("bloquear nome desconhecido recusado", x.err === true);

x = await call(A, "exportar", {});
check("exportar devolve a caixa", x.o.total === 5 && Array.isArray(x.o.recados));
x = await call(A, "apagar_tudo", {});
check("apagar_tudo exige confirmar", x.err === true);
x = await call(A, "apagar_tudo", { confirmar: true });
check("apagar_tudo apaga", x.o.ok === true && x.o.apagados === 5, JSON.stringify(x.o));
x = await call(A, "ler_mensagens", { incluir_lidas: true });
check("caixa vazia depois de apagar", x.o.total === 0, "total=" + x.o.total);
x = await call(F, "ler_mensagens", {});
check("caixa da outra ponta intacta", x.o.total >= 1);
console.log(falhas ? "\n" + falhas + " FALHA(S)" : "\nTUDO PASSOU");
process.exit(falhas ? 1 : 0);

