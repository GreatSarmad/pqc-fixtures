// Probe: a PQC certificate forwarded in an HTTP header by a TLS-terminating
// proxy overflows Node's default header buffer.
//
// Model a proxy configured to forward the supplied PEM in one HTTP/1.1
// header. Node applies one size budget to all request headers combined.
//
// Usage: node node-cert-header.mjs <cert.pem> [label]
// Exits 0 if the request completed, 1 if the certificate broke the request.

import http from 'node:http';
import fs from 'node:fs';

const certPath = process.argv[2];
const label = process.argv[3] ?? certPath;
if (!certPath) {
  console.error('usage: node node-cert-header.mjs <cert.pem> [label]');
  process.exit(2);
}

const pem = fs.readFileSync(certPath, 'utf8');
const headerValue = encodeURIComponent(pem);

const limit = http.maxHeaderSize;
console.log(`  certificate         ${pem.length.toLocaleString()} B PEM`);
console.log(`  URL-escaped header  ${headerValue.length.toLocaleString()} B`);
console.log(`  node header limit   ${limit.toLocaleString()} B (http.maxHeaderSize, default)`);

const server = http.createServer((req, res) => {
  // Reached only if the header survived parsing.
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('ok');
});

const finish = (ok, detail) => {
  server.close(() => {
    if (ok) {
      console.log(`  RESULT              PASS — ${label} was delivered intact`);
      process.exit(0);
    }
    console.log(`  RESULT              FAIL — ${detail}`);
    process.exit(1);
  });
};

server.listen(0, '127.0.0.1', () => {
  const { port } = server.address();
  const req = http.request(
    { host: '127.0.0.1', port, path: '/', headers: { 'x-client-cert': headerValue } },
    (res) => {
      res.resume();
      res.on('end', () => finish(res.statusCode === 200, `${label}: HTTP ${res.statusCode}`));
    },
  );
  req.on('error', (err) => {
    // With a large rejected request, the peer can close while the client
    // still has bytes in flight, before the HTTP response reaches it.
    if (err.code === 'ECONNRESET' && headerValue.length > limit) {
      finish(false, `${label}: connection reset before an HTTP status was received`);
      return;
    }
    console.error(`HTTP probe could not read a response: ${err.code || err.message}`);
    server.close(() => process.exit(2));
  });
  req.end();
});
