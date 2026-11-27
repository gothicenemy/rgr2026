/**
 * Interactive Web Visualizer for RGR (http://localhost:3000).
 * Run with: npm start
 */

const express = require('express');
const { CAServerHTTP } = require('./ca_server');
const {
    MAX_RADIO_CHUNK_BYTES,
    DEFAULT_TOPOLOGY,
    DistributedRadioCluster
} = require('./radio_network');

const PORT = process.env.PORT || 3000;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const HTML_PAGE = `<!DOCTYPE html>
<html lang="uk">
<head>
<meta charset="UTF-8">
<title>РГР — Імітація TLS/SSL у розподіленій радіомережі (6 нод + Root CA)</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; font-family: Segoe UI, Arial, sans-serif; background: #0f172a; color: #e2e8f0; }
  header {
    background: #1e293b; padding: 12px 22px; border-bottom: 1px solid #334155;
    display: flex; justify-content: space-between; align-items: center;
  }
  header h1 { margin: 0; font-size: 17px; color: #f8fafc; }
  .pill { background: #059669; color: #fff; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
  .grid { display: grid; grid-template-columns: 520px 1fr; gap: 16px; padding: 16px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }
  .card h2 { margin: 0 0 10px 0; font-size: 15px; color: #93c5fd; }
  svg { width: 100%; height: 310px; background: #0b1120; border-radius: 8px; border: 1px solid #1e293b; }
  .controls { display: flex; flex-direction: column; gap: 10px; margin-top: 12px; }
  .row { display: flex; gap: 8px; align-items: center; }
  select, input, button {
    padding: 7px 10px; border-radius: 6px; border: 1px solid #475569;
    background: #0f172a; color: #f8fafc; font-size: 13px;
  }
  select, input { flex: 1; }
  button { background: #2563eb; border: none; font-weight: 600; cursor: pointer; white-space: nowrap; }
  button.green { background: #059669; }
  button.purple { background: #7c3aed; }
  button.red { background: #dc2626; }
  pre {
    margin: 0; background: #090d16; color: #a7f3d0; padding: 12px; border-radius: 8px;
    font-family: Consolas, monospace; font-size: 12px; line-height: 1.45;
    height: 390px; overflow-y: auto; white-space: pre-wrap; border: 1px solid #1e293b;
  }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  th, td { padding: 6px 8px; border-bottom: 1px solid #334155; text-align: left; }
  th { color: #94a3b8; }
</style>
</head>
<body>
<header>
  <h1>РГР (Розширений варіант, Node.js) — TLS/SSL Handshake + Root CA + Радіомережа (6 нод)</h1>
  <div>
    <span class="pill">Root CA: 127.0.0.1:8443 (X.509 v3)</span>
    <span class="pill" style="background:#2563eb;margin-left:6px;">Radio MTU: 96 Bytes/Frame</span>
  </div>
</header>

<div class="grid">
  <div>
    <div class="card">
      <h2>Топологія радіомережі (6 нод, 7 фізичних лінків — неповнозв’язна)</h2>
      <svg viewBox="0 0 500 300" id="topo-svg">
        <rect x="180" y="10" width="140" height="34" rx="6" fill="#065f46" stroke="#34d399" stroke-width="1.5"/>
        <text x="250" y="31" text-anchor="middle" fill="#ecfdf5" font-size="12" font-weight="bold">Root CA Server (:8443)</text>

        <g id="links" stroke="#475569" stroke-width="2.5">
          <line id="link-Node-A-Node-B" x1="75" y1="170" x2="185" y2="95"/>
          <line id="link-Node-A-Node-C" x1="75" y1="170" x2="185" y2="245"/>
          <line id="link-Node-B-Node-D" x1="185" y1="95" x2="325" y2="95"/>
          <line id="link-Node-C-Node-D" x1="185" y1="245" x2="325" y2="95"/>
          <line id="link-Node-C-Node-E" x1="185" y1="245" x2="325" y2="245"/>
          <line id="link-Node-D-Node-F" x1="325" y1="95" x2="430" y2="170"/>
          <line id="link-Node-E-Node-F" x1="325" y1="245" x2="430" y2="170"/>
        </g>

        <g font-size="12" font-weight="bold" text-anchor="middle" fill="#fff">
          <circle cx="75" cy="170" r="26" fill="#1d4ed8" stroke="#60a5fa" stroke-width="2"/><text x="75" y="174">Node-A</text>
          <circle cx="185" cy="95" r="26" fill="#1d4ed8" stroke="#60a5fa" stroke-width="2"/><text x="185" y="99">Node-B</text>
          <circle cx="185" cy="245" r="26" fill="#1d4ed8" stroke="#60a5fa" stroke-width="2"/><text x="185" y="249">Node-C</text>
          <circle cx="325" cy="95" r="26" fill="#1d4ed8" stroke="#60a5fa" stroke-width="2"/><text x="325" y="99">Node-D</text>
          <circle cx="325" cy="245" r="26" fill="#1d4ed8" stroke="#60a5fa" stroke-width="2"/><text x="325" y="249">Node-E</text>
          <circle cx="430" cy="170" r="26" fill="#1d4ed8" stroke="#60a5fa" stroke-width="2"/><text x="430" y="174">Node-F</text>
        </g>
      </svg>

      <div class="controls">
        <div class="row">
          <select id="src"><option>Node-A</option><option>Node-B</option><option>Node-C</option><option>Node-D</option><option>Node-E</option><option>Node-F</option></select>
          <span>&rarr;</span>
          <select id="dst"><option>Node-F</option><option>Node-E</option><option>Node-D</option><option>Node-C</option><option>Node-B</option><option>Node-A</option></select>
          <button onclick="runHandshake()">1. TLS Handshake (7 кроків)</button>
        </div>
        <div class="row">
          <input id="chatText" value="Захищене повідомлення по сеансовому ключу AES-256-GCM!">
          <button class="green" onclick="sendChat()">2. Надіслати Chat</button>
          <button class="green" onclick="sendFile()">3. Надіслати Файл</button>
        </div>
        <div class="row">
          <input id="bcastText" value="Бродкаст усім вузлам топології (Spanning Tree)!">
          <button class="purple" onclick="runBroadcast()">4. Топологічний Broadcast</button>
        </div>
        <div class="row">
          <button class="red" onclick="revokeDst()">Відкликати сертифікат цільової ноди (CRL Test)</button>
        </div>
      </div>
    </div>
  </div>

  <div style="display:flex; flex-direction:column; gap:14px;">
    <div class="card">
      <h2>Журнал протоколу TLS/SSL, фрагментації радіопакетів та маршрутизації</h2>
      <pre id="console-out">Система готова. Оберіть дію ліворуч для запуску протоколу...</pre>
    </div>
    <div class="card">
      <h2>Телеметрія радіовузлів та сертифікатів X.509</h2>
      <table>
        <thead><tr><th>Вузол</th><th>TCP порт</th><th>Сусіди</th><th>X.509 Статус</th><th>TX фреймів</th><th>RX фреймів</th><th>Ретрансльовано</th></tr></thead>
        <tbody id="telemetry-body"></tbody>
      </table>
    </div>
  </div>
</div>

<script>
const out = document.getElementById('console-out');
function appendLog(title, text) {
  out.textContent = '=== ' + title + ' ===\\n' + text + '\\n\\n' + out.textContent;
}
function highlightRoute(route) {
  document.querySelectorAll('#links line').forEach(l => { l.setAttribute('stroke', '#475569'); l.setAttribute('stroke-width', '2.5'); });
  if (!route) return;
  for (let i = 0; i < route.length - 1; i++) {
    const a = route[i], b = route[i+1];
    const el = document.getElementById('link-' + a + '-' + b) || document.getElementById('link-' + b + '-' + a);
    if (el) { el.setAttribute('stroke', '#34d399'); el.setAttribute('stroke-width', '4.5'); }
  }
}
async function api(path, body) {
  const res = await fetch(path, {
    method: body ? 'POST' : 'GET',
    headers: { 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  });
  return res.json();
}
async function refreshTelemetry() {
  const data = await api('/api/state');
  const tbody = document.getElementById('telemetry-body');
  tbody.innerHTML = data.nodes.map(n =>
    '<tr>' +
      '<td><b>' + n.id + '</b></td>' +
      '<td>127.0.0.1:' + n.port + '</td>' +
      '<td>' + n.neighbors.join(', ') + '</td>' +
      '<td style="color:' + (n.revoked ? '#f87171' : '#34d399') + '">' + (n.revoked ? 'REVOKED' : 'VALID (' + n.serial.slice(0,10) + '...)') + '</td>' +
      '<td>' + n.stats.txFrames + ' (' + n.stats.txBytes + ' B)</td>' +
      '<td>' + n.stats.rxFrames + '</td>' +
      '<td>' + n.stats.relayedFrames + '</td>' +
    '</tr>'
  ).join('');
}
async function runHandshake() {
  const src = document.getElementById('src').value, dst = document.getElementById('dst').value;
  const r = await api('/api/handshake', { src, dst });
  if (r.error) appendLog('ПОМИЛКА HANDSHAKE (' + src + ' -> ' + dst + ')', r.error);
  else { highlightRoute(r.route); appendLog('TLS HANDSHAKE: ' + src + ' <-> ' + dst, r.trace.join('\\n')); }
  refreshTelemetry();
}
async function sendChat() {
  const src = document.getElementById('src').value, dst = document.getElementById('dst').value;
  const text = document.getElementById('chatText').value;
  const r = await api('/api/chat', { src, dst, text });
  if (r.error) appendLog('ПОМИЛКА', r.error);
  else { highlightRoute(r.route); appendLog('ЗАХИЩЕНИЙ ЧАТ (' + src + ' -> ' + dst + ')', JSON.stringify(r, null, 2)); }
  refreshTelemetry();
}
async function sendFile() {
  const src = document.getElementById('src').value, dst = document.getElementById('dst').value;
  const r = await api('/api/file', { src, dst });
  if (r.error) appendLog('ПОМИЛКА', r.error);
  else { highlightRoute(r.route); appendLog('ПЕРЕДАЧА ФАЙЛУ (' + src + ' -> ' + dst + ')', JSON.stringify(r, null, 2)); }
  refreshTelemetry();
}
async function runBroadcast() {
  const src = document.getElementById('src').value;
  const text = document.getElementById('bcastText').value;
  const r = await api('/api/broadcast', { src, text });
  document.querySelectorAll('#links line').forEach(l => { l.setAttribute('stroke', '#a855f7'); l.setAttribute('stroke-width', '3.5'); });
  appendLog('ТОПОЛОГІЧНИЙ BROADCAST ВІД ' + src, JSON.stringify(r, null, 2));
  refreshTelemetry();
}
async function revokeDst() {
  const dst = document.getElementById('dst').value;
  const r = await api('/api/revoke', { nodeId: dst });
  appendLog('ВІДКЛИКАННЯ СЕРТИФІКАТА В ROOT CA', JSON.stringify(r, null, 2));
  refreshTelemetry();
}
refreshTelemetry();
</script>
</body>
</html>`;

async function startVisualizer() {
    const caSrv = new CAServerHTTP('127.0.0.1', 8443);
    await caSrv.start();

    const cluster = new DistributedRadioCluster(caSrv.baseUrl, DEFAULT_TOPOLOGY, 9201);
    await cluster.startAll();

    const app = express();
    app.use(express.json());

    app.get('/', (req, res) => {
        res.type('html').send(HTML_PAGE);
    });

    app.get('/api/state', (req, res) => {
        const nodes = Object.entries(cluster.nodes).map(([id, node]) => {
            const caRec = caSrv.ca.issuedCerts.get(id) || {};
            return {
                id,
                port: node.port,
                neighbors: Array.from(node.neighbors).sort(),
                serial: node.identity.serialHex,
                revoked: !!caRec.revoked,
                stats: node.stats
            };
        });
        res.json({ mtu: MAX_RADIO_CHUNK_BYTES, nodes });
    });

    app.post('/api/handshake', async (req, res) => {
        try {
            const { src, dst } = req.body;
            const out = await cluster.nodes[src].performTlsHandshake(dst);
            res.json(out);
        } catch (err) {
            res.status(400).json({ error: err.message });
        }
    });

    app.post('/api/chat', async (req, res) => {
        try {
            const { src, dst, text } = req.body;
            const tx = await cluster.nodes[src].sendSecureChat(dst, text);
            await sleep(150);
            const rx = cluster.nodes[dst].inboxMessages.at(-1);
            res.json({ ...tx, decryptedOnReceiver: rx?.text });
        } catch (err) {
            res.status(400).json({ error: err.message });
        }
    });

    app.post('/api/file', async (req, res) => {
        try {
            const { src, dst } = req.body;
            const buf = Buffer.from(
                'KPI RGR Encrypted File Payload (Node.js)\n' +
                'Protected by AES-256-GCM session key & fragmented into <=96B radio frames.\n'.repeat(6),
                'utf8'
            );
            const tx = await cluster.nodes[src].sendSecureFile(dst, 'mission_data.txt', buf);
            await sleep(250);
            const rx = cluster.nodes[dst].inboxFiles.at(-1);
            res.json({ ...tx, receiverSha256Verified: rx?.integrityOk });
        } catch (err) {
            res.status(400).json({ error: err.message });
        }
    });

    app.post('/api/broadcast', async (req, res) => {
        try {
            const { src, text } = req.body;
            const out = await cluster.nodes[src].sendTopologyBroadcast(text);
            const others = Object.keys(cluster.nodes).filter((n) => n !== src);
            const deadline = Date.now() + 8000;
            while (Date.now() < deadline) {
                const done = others.every((n) =>
                    cluster.nodes[n].inboxBroadcasts.some((b) => b.bcastId === out.broadcastId)
                );
                if (done) break;
                await sleep(80);
            }
            const verifiedReceptions = {};
            for (const nid of others) {
                const hit = cluster.nodes[nid].inboxBroadcasts.find((b) => b.bcastId === out.broadcastId);
                if (hit) verifiedReceptions[nid] = hit.path;
            }
            res.json({ ...out, verifiedReceptions });
        } catch (err) {
            res.status(400).json({ error: err.message });
        }
    });

    app.post('/api/revoke', (req, res) => {
        const { nodeId } = req.body;
        const ok = caSrv.ca.revokeNode(nodeId);
        res.json({ nodeId, revokedInRootCa: ok });
    });

    app.listen(PORT, () => {
        console.log(`RGR Interactive Web Visualizer running on http://localhost:${PORT}`);
        console.log(`Root CA Server running on ${caSrv.baseUrl}`);
    });
}

startVisualizer().catch((err) => {
    console.error(err);
    process.exit(1);
});
