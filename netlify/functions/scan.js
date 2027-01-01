import dns from 'node:dns/promises';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';

const PRIVATE_V4 = [
  /^0\./, /^10\./, /^127\./, /^169\.254\./, /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./, /^192\.0\.0\./, /^192\.0\.2\./, /^198\.18\./, /^198\.19\./,
  /^198\.51\.100\./, /^203\.0\.113\./, /^22[4-9]\./, /^23\d\./, /^24\d\./, /^25[0-5]\./
];
function isPrivateAddress(ip) {
  if (net.isIPv4(ip)) return PRIVATE_V4.some(r => r.test(ip));
  if (net.isIPv6(ip)) {
    const v = ip.toLowerCase();
    return v === '::' || v === '::1' || v.startsWith('fc') || v.startsWith('fd') || /^fe[89ab]/.test(v) || v.startsWith('::ffff:127.') || v.startsWith('::ffff:10.') || v.startsWith('::ffff:192.168.');
  }
  return true;
}
async function validatePublicTarget(raw) {
  let u;
  try { u = new URL(raw); } catch { throw new Error('Enter a valid website URL.'); }
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('Only HTTP and HTTPS website URLs are supported.');
  if (u.username || u.password) throw new Error('URLs containing credentials are not allowed.');
  if (!u.hostname || u.hostname === 'localhost' || !u.hostname.includes('.')) throw new Error('Enter a public website hostname.');
  if (u.port && !['80', '443'].includes(u.port)) throw new Error('For safety, only standard web ports 80 and 443 are supported.');
  if (net.isIP(u.hostname)) {
    if (isPrivateAddress(u.hostname)) throw new Error('Private or local network addresses cannot be scanned.');
  } else {
    let records;
    try { records = await dns.lookup(u.hostname, { all: true, verbatim: true }); } catch { throw new Error('The website hostname could not be resolved.'); }
    if (!records.length || records.some(r => isPrivateAddress(r.address))) throw new Error('The hostname resolves to a private or restricted network address.');
  }
  return u;
}
async function safeRequest(url, method = 'GET') {
  const target = await validatePublicTarget(url);
  const addresses = net.isIP(target.hostname)
    ? [{ address: target.hostname, family: net.isIP(target.hostname) }]
    : await dns.lookup(target.hostname, { all: true, verbatim: true });
  if (!addresses.length || addresses.some(r => isPrivateAddress(r.address))) throw new Error('The hostname resolves to a private or restricted network address.');
  // Pin the connection to an already-validated public address to reduce DNS-rebinding SSRF risk.
  const chosen = addresses.find(r => r.family === 4) || addresses[0];
  const transport = target.protocol === 'https:' ? https : http;
  return await new Promise((resolve, reject) => {
    const req = transport.request({
      protocol: target.protocol,
      hostname: target.hostname,
      port: target.port || (target.protocol === 'https:' ? 443 : 80),
      path: `${target.pathname}${target.search}`,
      method,
      timeout: 9000,
      headers: { 'User-Agent': 'SecureSite-Security-Checker/1.0 (+non-intrusive public checks)', 'Accept': '*/*' },
      lookup: (_hostname, options, callback) => {
        if (options && options.all) callback(null, [chosen]);
        else callback(null, chosen.address, chosen.family);
      }
    }, response => {
      response.resume();
      resolve({ status: response.statusCode || 0, headers: response.headers, finalUrl: target.toString() });
    });
    req.on('timeout', () => req.destroy(new Error('Request timed out.')));
    req.on('error', reject);
    req.end();
  });
}
function check(id, title, status, detail, fix, category) { return { id, title, status, detail, fix, category }; }

export const handler = async (event) => {
  const headers = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
  if (event.httpMethod === 'OPTIONS') return { statusCode: 204, headers: { ...headers, 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Allow-Methods': 'POST, OPTIONS' }, body: '' };
  if (event.httpMethod !== 'POST') return { statusCode: 405, headers, body: JSON.stringify({ error: 'Method not allowed. Use POST.' }) };
  try {
    const body = JSON.parse(event.body || '{}');
    if (body.authorizationConfirmed !== true) return { statusCode: 400, headers, body: JSON.stringify({ error: 'Confirm that you own the website or have permission to scan it.' }) };
    const initial = await validatePublicTarget(body.url);
    const response = await safeRequest(initial.toString());
    const h = response.headers;
    const https = initial.protocol === 'https:';
    const checks = [];
    checks.push(check('https', 'HTTPS connection', https ? 'pass' : 'fail', https ? 'The website was submitted using HTTPS.' : 'The website URL uses HTTP rather than HTTPS.', 'Enable HTTPS with a valid TLS certificate and redirect HTTP traffic to HTTPS.', 'Encryption'));
    checks.push(check('tls', 'TLS certificate', https ? 'pass' : 'info', https ? 'The HTTPS request completed with normal certificate validation.' : 'TLS certificate validation was not applicable because the submitted URL uses HTTP.', 'Use a trusted certificate, monitor its expiry and renew it before it expires.', 'Encryption'));
    const hsts = h['strict-transport-security'];
    checks.push(check('hsts', 'Strict-Transport-Security', hsts ? 'pass' : 'warning', hsts ? `HSTS is enabled (${hsts.slice(0, 180)}).` : 'The Strict-Transport-Security response header was not detected.', 'After confirming HTTPS is reliable, enable HSTS with an appropriate max-age. Review subdomain impact before adding includeSubDomains or preload.', 'Security headers'));
    const csp = h['content-security-policy'];
    checks.push(check('csp', 'Content-Security-Policy', csp ? 'pass' : 'fail', csp ? 'A Content-Security-Policy header was detected.' : 'A Content-Security-Policy header was not detected.', 'Define a policy that restricts resource origins. Start with Content-Security-Policy-Report-Only, review violations, then enforce a tested policy.', 'Security headers'));
    const frame =  h['x-frame-options'] || (csp && /frame-ancestors/i.test(csp));
    checks.push(check('frame', 'Clickjacking protection', frame ? 'pass' : 'warning', frame ? 'A recognised clickjacking protection directive was detected.' : 'Neither X-Frame-Options nor a CSP frame-ancestors directive was detected.', 'Set X-Frame-Options: DENY or SAMEORIGIN, or configure CSP frame-ancestors according to legitimate embedding needs.', 'Security headers'));
    const mime = h['x-content-type-options'];
    checks.push(check('mime', 'X-Content-Type-Options', mime && /nosniff/i.test(mime) ? 'pass' : 'warning', mime ? `Header value: ${mime}` : 'The X-Content-Type-Options header was not detected.', 'Set X-Content-Type-Options: nosniff to reduce MIME-type confusion.', 'Security headers'));
    const referrer = h['referrer-policy'];
    checks.push(check('referrer', 'Referrer-Policy', referrer ? 'pass' : 'warning', referrer ? `Header value: ${referrer}` : 'The Referrer-Policy header was not detected.', 'Consider a policy such as strict-origin-when-cross-origin, based on your privacy requirements.', 'Security headers'));
    const server = h['server'];
    const powered = h['x-powered-by'];
    const disclosure = [server && `Server: ${server}`, powered && `X-Powered-By: ${powered}`].filter(Boolean).join('; ');
    checks.push(check('server', 'Server information disclosure', disclosure ? 'warning' : 'pass', disclosure ? `The response exposes identifying headers (${disclosure.slice(0, 220)}).` : 'No common server-identifying headers were detected.', 'Where practical, remove unnecessary server and framework version details from public response headers.', 'Information disclosure'));
    const paths = ['/.env', '/.git/HEAD', '/backup.zip', '/database.sql'];
    const exposed = [];
    for (const path of paths) {
      try { const r = await safeRequest(new URL(path, initial.origin).toString(), 'HEAD'); if (r.status >= 200 && r.status < 300) exposed.push(path); }
      catch { /* A path-level failure is not treated as exposure. */ }
    }
    checks.push(check('paths', 'Common sensitive paths', exposed.length ? 'fail' : 'pass', exposed.length ? `Potentially exposed paths returned a successful response: ${exposed.join(', ')}. Verify manually; a 200 response alone does not prove sensitive content is present.` : 'The tested common paths did not return a successful response. This limited list cannot detect every exposed file.', 'Review the listed paths manually. Remove sensitive files from the public web root, deny access to repository and backup paths, and never store secrets in deployable directories.', 'Exposure checks'));
    const passed = checks.filter(c => c.status === 'pass').length;
    const warnings = checks.filter(c => c.status === 'warning').length;
    const failed = checks.filter(c => c.status === 'fail').length;
    const score = Math.max(0, Math.round((passed + checks.filter(c => c.status === 'info').length * 0.5) / checks.length * 100 - warnings * 3 - failed * 8));
    return { statusCode: 200, headers, body: JSON.stringify({ url: initial.origin, scannedAt: new Date().toISOString(), score, summary: { passed, warnings, failed }, checks, scope: 'Basic non-intrusive public HTTP checks. Not a penetration test.' }) };
  } catch (err) {
    const message = err.name === 'AbortError' ? 'The website took too long to respond. Try again later.' : (err.message || 'Unable to scan this website.');
    return { statusCode: 400, headers, body: JSON.stringify({ error: message }) };
  }
};
