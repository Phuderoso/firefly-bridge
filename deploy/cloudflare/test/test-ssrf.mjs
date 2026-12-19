// SSRF checks for per-participant webhook URLs. No network.
import { validaUrlWebhook } from "../src/webhook.ts";

let falhas = 0, total = 0;
function check(nome, cond, info = "") { total++; console.log((cond ? "PASS" : "FALHA") + "  " + nome + (info ? "  — " + info : "")); if (!cond) falhas++; }

const bad = [
  "http://hooks.example.com/wake",
  "https://127.0.0.1/wake",
  "https://localhost/wake",
  "https://10.1.2.3/wake",
  "https://192.168.0.9/wake",
  "https://172.16.1.1/wake",
  "https://169.254.169.254/",
  "https://[::1]/wake",
  "https://metadata.google.internal/",
  "https://user:pass@hooks.example.com/wake",
];
for (const u of bad) {
  const r = validaUrlWebhook(u);
  check("recusa " + u, r.ok === false, r.ok ? "aceitou" : r.motivo);
}
const good = validaUrlWebhook("https://hooks.example.com/wake");
check("aceita https público", good.ok === true && good.url.startsWith("https://hooks.example.com/"));
const loop = validaUrlWebhook("http://127.0.0.1:8899/hook", { allowLoopback: true });
check("loopback só com allowLoopback", loop.ok === true);
const loopOff = validaUrlWebhook("http://127.0.0.1:8899/hook");
check("loopback recusado por padrão", loopOff.ok === false);

console.log("RESULTADO ssrf: " + (total - falhas) + "/" + total);
process.exit(falhas ? 1 : 0);
