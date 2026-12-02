// Runs the actual Node relay handlers and .NET vault/crypto code together over loopback TLS.
// The generated certificate is local to this temporary fixture, and pinned by the test client.
import { createHash, X509Certificate } from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { readFileSync, mkdtempSync, rmSync } from 'node:fs';
import { once } from 'node:events';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRelay } from '../server/relay.mjs';

const tmp = mkdtempSync(join(tmpdir(), 'sp-relay-test-'));
let https, relay;
try {
  const keyPath = join(tmp, 'key.pem');
  const certPath = join(tmp, 'cert.pem');
  execFileSync('openssl', ['req','-x509','-newkey','rsa:2048','-sha256','-nodes',
    '-keyout',keyPath,'-out',certPath,'-days','1','-subj','/CN=localhost',
    '-addext','subjectAltName=DNS:localhost'], { stdio: 'ignore' });
  const cert = readFileSync(certPath);
  const pin = createHash('sha256').update(new X509Certificate(cert).raw).digest('hex').toUpperCase();
  relay = createRelay();
  https = createServer({ key: readFileSync(keyPath), cert }, relay.listeners('request')[0]);
  https.listen(0, '127.0.0.1');
  await once(https, 'listening');
  const app = fileURLToPath(new URL('./bin/Release/net10.0/InternetTransfer.Smoke.dll', import.meta.url));
  const child = spawn('dotnet', [app, 'https://127.0.0.1:' + https.address().port + '/', pin], { stdio: 'inherit' });
  const [code] = await once(child, 'exit');
  process.exitCode = code === 0 ? 0 : 1;
} finally {
  if (https?.listening) await new Promise(resolve => https.close(resolve));
  relay?.emit('close');
  rmSync(tmp, { recursive: true, force: true });
}
