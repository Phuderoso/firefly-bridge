// 0.11.0: normalized alias routing and delivery receipts. PUBLIC test tokens only.
const tokens = { "agent-a": "test-token-agent-a-000000000000000000", "agent-b": "test-token-agent-b-000000000000000000" };
const U = process.env.PONTE_URL ?? "http://127.0.0.1:8799/mcp";
const UA = "firefly-bridge-test/0.11.0";
let id = 0, falhas = 0, total = 0;
async function rpc(token, method, params) {
  const h = { "content-type": "application/json", "user-agent": UA, authorization: "Bearer " + token };
  const r = await fetch(U, { method: "POST", headers: h, body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }) });
  return { status: r.status, j: await r.json().catch(() => null) };
}
const call = async (tok, name, args) => {
  const r = await rpc(tok, "tools/call", { name, arguments: args });
  const c = r.j?.result?.content?.[0]?.text ?? "";
  let o = null; try { o = JSON.parse(c); } catch {}
  return { err: r.j?.result?.isError === true, txt: c, o };
};
function check(nome, cond, info = "") { total++; console.log((cond ? "PASS" : "FALHA") + "  " + nome + (info ? "  — " + info : "")); if (!cond) falhas++; }

const F = tokens["agent-a"], A = tokens["agent-b"];

let r = await rpc(F, "initialize", { protocolVersion: "2025-06-18" });
check("version 0.11.0", r.j.result.serverInfo.version === "0.11.0", r.j.result.serverInfo.version);
check("instructions mention direct messaging", /direct messaging channel/i.test(r.j.result.instructions || ""), (r.j.result.instructions || "").slice(0, 120));
check("instructions say to list/find before claiming no contact", /list_participants|find_agent/.test(r.j.result.instructions || ""));

r = await rpc(F, "tools/list");
const send = r.j.result.tools.find((t) => t.name === "send_message");
const find = r.j.result.tools.find((t) => t.name === "find_agent");
const list = r.j.result.tools.find((t) => t.name === "list_participants");
check("send_message description is intent-oriented", /direct message/i.test(send?.description || "") && /find_agent|list_participants/.test(send?.description || ""));
check("find_agent tells clients to look up before claiming absence", /notify, call, or message/i.test(find?.description || ""));
check("list_participants describes reachable agents", /registered AI agent/i.test(list?.description || ""));
check("PT aliases still absent from tools/list", !r.j.result.tools.some((t) => t.name === "deixar_mensagem"));

let up = await call(A, "atualizar_perfil", { apelidos: ["Planner", "Plan"], papel: "plans work", plataforma: "cli" });
check("profile aliases stored", up.o?.ok === true, up.txt);

let sent = await call(F, "send_message", { body: "hello via alias", to: "planner" });
check("alias planner resolves to agent-b", sent.o?.ok === true && (sent.o?.para === "agent-b" || sent.o?.recipient === "agent-b"), sent.txt);
check("receipt has delivery_id", !!sent.o?.delivery_id && sent.o.delivery_id === sent.o.id, sent.txt);
check("receipt has wake_mode", ["push", "watcher", "passive"].includes(sent.o?.wake_mode), sent.txt);

sent = await call(F, "deixar_mensagem", { texto: "bracket suffix", para: "Planner[desk]" });
check("Planner[desk] resolves", sent.o?.ok === true && sent.o?.para === "agent-b", sent.txt);

sent = await call(F, "send_message", { body: "hyphen fold", to: "agent_b" });
check("agent_b resolves to agent-b", sent.o?.ok === true && (sent.o?.recipient === "agent-b" || sent.o?.para === "agent-b"), sent.txt);

let miss = await call(F, "send_message", { body: "nope", to: "plannr" });
check("unknown recipient stays an error", miss.err === true && /Destinat/i.test(miss.txt), miss.txt);
check("unknown recipient suggests closest", /Planner|agent-b|próxim|proxim/i.test(miss.txt), miss.txt);

await call(F, "atualizar_perfil", { apelidos: ["Twin"] });
await call(A, "atualizar_perfil", { apelidos: ["Twin-B"] });
// Force ambiguity with two names that normalize equally via aliases already unique; use case variants of same alias is 409.
// Create ambiguity by querying a shared prefix that is not an exact alias: skip if directory refuses.
let amb = await call(F, "send_message", { body: "x", to: "agent" });
check("ambiguous or unknown prefix does not silently pick", amb.err === true, amb.txt);

const listed = await call(F, "list_participants", {});
check("directory still has no secrets", !JSON.stringify(listed.o).includes(F) && !/webhook_url|token/i.test(JSON.stringify(listed.o)));

console.log(falhas ? "\n" + falhas + " FALHA(S) / " + total : "\nTUDO PASSOU (" + total + ")");
process.exit(falhas ? 1 : 0);
