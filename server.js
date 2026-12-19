'use strict';
const http = require('node:http');
const routes = new Set(['POST /api/login', 'POST /api/mod-key', 'POST /api/license', 'POST /api/verify', 'GET /healthz']);

http.createServer(async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  function fail(status, message) {
    res.writeHead(status).end(JSON.stringify({success:false, message}));
  }
  if (req.url === '/' && req.method === 'GET') return res.end('{"service":"Dark Visuals API"}');
  if (!routes.has(req.method + ' ' + req.url)) return fail(404, 'Unknown endpoint');
  try {
    const options = {method:req.method, redirect:'error', signal:AbortSignal.timeout(13000)};
    if (req.method === 'POST') {
      if (req.headers['content-type']?.split(';')[0].trim() !== 'application/json') return fail(415, 'JSON required');
      const chunks = [];
      let size = 0;
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 32768) return fail(413, 'Request too large');
        chunks.push(chunk);
      }
      options.body = Buffer.concat(chunks);
      options.headers = {'Content-Type':'application/json'};
    }
    const upstream = await fetch('https://darkvisuals.vercel.app' + req.url, options);
    if (req.url === '/healthz') {
      if (!upstream.ok || (await upstream.text()).trim() !== 'ok') return fail(503, 'Unavailable');
      res.setHeader('Content-Type','text/plain');
      res.setHeader('X-Launcher-Editions', upstream.headers.get('x-launcher-editions') || 'none');
      return res.end('ok');
    }
    if (!upstream.headers.get('content-type')?.includes('application/json')) return fail(502, 'Invalid upstream response');
    const data = await upstream.json();
    res.writeHead(upstream.status).end(JSON.stringify(data));
  } catch {
    fail(502, 'Server unavailable');
  }
}).listen(process.env.PORT || 10000, '0.0.0.0');
