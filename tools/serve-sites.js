/**
 * Zero-dependency dual-origin CORS static server for WWAW MVP 0.3 testing & live demo.
 * Serves Site A (openaw-auditor) and Site B (openaw-research-peer) on distinct origins.
 */

import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
};

export function createStaticSiteServer(rootDir, { onRequest } = {}) {
  const rootResolved = path.resolve(rootDir);
  const rootPrefix = rootResolved.endsWith(path.sep) ? rootResolved : `${rootResolved}${path.sep}`;

  return http.createServer(async (req, res) => {
    if (onRequest) {
      onRequest(req);
    }
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Accept, Content-Type');
    res.setHeader('X-Content-Type-Options', 'nosniff');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const rawPath = (req.url || '/').split('?')[0];
    let urlPath;
    try {
      urlPath = decodeURIComponent(rawPath);
    } catch {
      res.writeHead(400);
      res.end('Bad Request');
      return;
    }
    if (urlPath.includes('\0')) {
      res.writeHead(400);
      res.end('Bad Request');
      return;
    }
    const rel = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
    const full = path.resolve(rootResolved, rel);
    if (full !== rootResolved && !full.startsWith(rootPrefix)) {
      res.writeHead(403);
      res.end('Forbidden');
      return;
    }
    try {
      const realRoot = await fs.realpath(rootResolved);
      const realRootPrefix = realRoot.endsWith(path.sep) ? realRoot : `${realRoot}${path.sep}`;
      const realTarget = await fs.realpath(full);
      if (realTarget !== realRoot && !realTarget.startsWith(realRootPrefix)) {
        res.writeHead(403);
        res.end('Forbidden');
        return;
      }
      const data = await fs.readFile(realTarget);
      const ext = path.extname(realTarget);
      res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
      res.end(data);
    } catch {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not found' }));
    }
  });
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const siteA = createStaticSiteServer(path.join(repoRoot, 'sites', 'openaw-auditor'));
  const siteB = createStaticSiteServer(path.join(repoRoot, 'sites', 'openaw-research-peer'));
  siteA.listen(4101, '127.0.0.1', () => console.log('Site A (openaw-auditor): http://127.0.0.1:4101'));
  siteB.listen(4102, '127.0.0.1', () => console.log('Site B (openaw-research-peer): http://127.0.0.1:4102'));
}
