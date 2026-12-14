const { applySecurityHeaders } = require('../server/security/password');
const { handleApiRequest } = require('../server/routes/api');

module.exports = async function vercelApiHandler(req, res) {
  applySecurityHeaders(res);

  const host = req.headers['x-forwarded-host'] || req.headers.host || 'localhost';
  const proto = req.headers['x-forwarded-proto'] || 'https';
  const parsedUrl = new URL(req.url || '/api', `${proto}://${host}`);

  let pathname = parsedUrl.pathname;
  if (pathname === '/api/index.js' || pathname === '/api/index' || pathname === '/api') {
    const forwardedPath = parsedUrl.searchParams.get('__pathname');
    if (forwardedPath) {
      pathname = forwardedPath.startsWith('/') ? forwardedPath : `/${forwardedPath}`;
    }
  }
  parsedUrl.searchParams.delete('__pathname');

  return handleApiRequest(req, res, pathname, parsedUrl.searchParams);
};
