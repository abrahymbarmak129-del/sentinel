// The "protected app": a deliberately small, vulnerable-by-design demo (it reflects input unescaped and
// concatenates it into a fake SQL string) so we can prove the WAF in front of it stops real attack payloads.
import http from 'node:http';
export const hits = { count: 0, last: [] };
export function startDemoApp(port) {
  const s = http.createServer((req, res) => {
    hits.count++; hits.last.push(req.method + ' ' + req.url); hits.last = hits.last.slice(-50);
    const u = new URL(req.url, 'http://x');
    let body = '';
    req.on('data', (d) => (body += d));
    req.on('end', () => {
      if (u.pathname === '/login' && req.method === 'POST') {
        let f = {}; try { f = JSON.parse(body); } catch {}
        const ok = f.username === 'admin' && f.password === 'S3cret-demo';
        res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok }));
      }
      if (u.pathname === '/search') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end(`<h1>Results for ${u.searchParams.get('q') ?? ''}</h1>`); }
      if (u.pathname === '/items') { const id = u.searchParams.get('id') ?? ''; res.writeHead(200, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ query: `SELECT * FROM items WHERE id = ${id}`, items: [{ id: 1, name: 'demo item' }] })); }
      res.writeHead(200, { 'content-type': 'text/html' }); res.end('<h1>Protected demo app</h1><p>/search?q= , /items?id= , POST /login</p>');
    });
  });
  return new Promise((r) => s.listen(port, '127.0.0.1', () => r(s)));
}
if (process.argv[1].endsWith('demo-app.js')) startDemoApp(Number(process.env.APP_PORT || 8700)).then(() => console.log('demo app on', process.env.APP_PORT || 8700));
