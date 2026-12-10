const http = require('http');
const fs = require('fs');
const path = require('path');
const { PORT, HOST } = require('./config');
const { applySecurityHeaders } = require('./security/password');
const { handleApiRequest } = require('./routes/api');
const { ensurePostgresReady, getPostgresStatus } = require('./db/postgres');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function createAppServer() {
  return http.createServer(async (req, res) => {
    applySecurityHeaders(res);

    const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;

    if (pathname.startsWith('/api/')) {
      return handleApiRequest(req, res, pathname, parsedUrl.searchParams);
    }

    let relativePath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
    const safePath = path.normalize(path.join(PUBLIC_DIR, relativePath));

    if (!safePath.startsWith(PUBLIC_DIR)) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Akses ditolak.');
    }

    let targetFile = safePath;
    if (!fs.existsSync(targetFile) || fs.statSync(targetFile).isDirectory()) {
      targetFile = path.join(PUBLIC_DIR, 'index.html');
    }

    try {
      const ext = path.extname(targetFile).toLowerCase();
      const contentType = MIME_TYPES[ext] || 'application/octet-stream';
      const content = fs.readFileSync(targetFile);
      res.writeHead(200, { 'Content-Type': contentType });
      res.end(content);
    } catch {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Berkas tidak ditemukan.');
    }
  });
}

if (require.main === module) {
  (async () => {
    await ensurePostgresReady(true);
    const dbStatus = getPostgresStatus();
    const server = createAppServer();
    server.listen(PORT, HOST, () => {
      console.log(`[ZISWAF Digital Amanah] Server berjalan di http://${HOST}:${PORT}`);
      console.log(`[ZISWAF Digital Amanah] Basis data aktif: ${dbStatus.engine_label}`);
    });
  })();
}

module.exports = { createAppServer };
