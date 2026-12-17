// Mock do webhook: registra cada POST (hora, auth ok?) e responde com o status configurado em /_status?code=NNN.
import http from "node:http";
const port = Number(process.argv[2] || 8899);
let code = 200; const hits = [];
http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");
  if (u.pathname === "/_status") { code = Number(u.searchParams.get("code")); res.end("ok"); return; }
  if (u.pathname === "/_hits") { res.setHeader("content-type", "application/json"); res.end(JSON.stringify(hits)); return; }
  if (u.pathname === "/_reset") { hits.length = 0; code = 200; res.end("ok"); return; }
  let b = ""; req.on("data", (c) => (b += c));
  req.on("end", () => {
    let ev = null; try { ev = JSON.parse(b).evento; } catch {}
    hits.push({ t: Date.now(), status: code, auth: (req.headers.authorization || "").startsWith("Bearer "), evento: ev });
    res.statusCode = code; res.end("mock");
  });
}).listen(port, "127.0.0.1", () => console.log("mock on", port));
