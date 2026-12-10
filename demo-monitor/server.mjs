import http from 'node:http';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const PORT = Number(process.env.DEMO_MONITOR_PORT ?? 4199);
const HOST = '127.0.0.1';
const __dir = dirname(fileURLToPath(import.meta.url));
const indexHtml = readFileSync(join(__dir, 'index.html'), 'utf8');

/** @type {Array<{ id: number; receivedAt: string; file: string; os: string; clientTime: string; source: string }>} */
const events = [];
let nextId = 1;

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  });
  res.end(JSON.stringify(data));
}

const server = http.createServer((req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    });
    res.end();
    return;
  }

  if (req.method === 'GET' && (req.url === '/' || req.url === '/index.html')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(indexHtml);
    return;
  }

  if (req.method === 'GET' && req.url === '/events') {
    sendJson(res, 200, { count: events.length, events });
    return;
  }

  if (req.method === 'DELETE' && req.url === '/events') {
    events.length = 0;
    sendJson(res, 200, { ok: true });
    return;
  }

  if (req.method === 'POST' && req.url === '/hit') {
    let body = '';
    req.on('data', (chunk) => {
      if (body.length < 4096) body += chunk;
    });
    req.on('end', () => {
      let parsed = {};
      try {
        parsed = JSON.parse(body || '{}');
      } catch {
        parsed = {};
      }
      const entry = {
        id: nextId++,
        receivedAt: new Date().toISOString(),
        file: String(parsed.file ?? 'unknown-file').slice(0, 120),
        os: String(parsed.os ?? 'unknown-os').slice(0, 80),
        clientTime: String(parsed.time ?? new Date().toISOString()).slice(0, 64),
        source: String(parsed.source ?? 'local-demo-file').slice(0, 40),
      };
      events.unshift(entry);
      if (events.length > 50) events.pop();
      console.log(`[DEMO HIT #${entry.id}] ${entry.receivedAt} | OS=${entry.os} | file=${entry.file}`);
      sendJson(res, 200, { ok: true, id: entry.id });
    });
    return;
  }

  sendJson(res, 404, { error: 'Not found' });
});

server.listen(PORT, HOST, () => {
  console.log(`Skeltoon Demo Impact Monitor running at http://${HOST}:${PORT}`);
  console.log('Localhost-only benign execution log for judge demonstrations. Press Ctrl+C to stop.');
});
