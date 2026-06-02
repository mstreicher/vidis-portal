/**
 * Startet den Express-Server (HTTP) und davor einen HTTPS-Proxy.
 * Kein Admin / keine Systemrechte nötig.
 *
 * HTTP  → localhost:3000  (intern, Express)
 * HTTPS → localhost:3443  (öffentlich, SSL-Proxy)
 */

const { spawn } = require('child_process');
const path = require('path');
require('dotenv').config();

const HTTP_PORT  = parseInt(process.env.PORT       || '3000', 10);
const HTTPS_PORT = parseInt(process.env.HTTPS_PORT || '3443', 10);
const isWin      = process.platform === 'win32';

function run(cmd, args, label) {
  const proc = spawn(cmd, args, {
    stdio: 'pipe',
    shell: true  // shell:true löst Leerzeichen-im-Pfad Problem auf Windows
  });

  proc.stdout.on('data', d => process.stdout.write(`[${label}] ${d}`));
  proc.stderr.on('data', d => process.stderr.write(`[${label}] ${d}`));

  proc.on('exit', code => {
    if (code !== 0) {
      console.error(`[${label}] Prozess beendet (code ${code}).`);
      process.exit(code);
    }
  });

  return proc;
}

console.log(`\n🚀  Starte VIDIS Self-Service Portal`);
console.log(`   HTTP  (intern):      http://localhost:${HTTP_PORT}`);
console.log(`   HTTPS (öffentlich):  https://localhost:${HTTPS_PORT}\n`);
console.log(`⚠️   Beim ersten Öffnen im Browser einmalig "Trotzdem fortfahren" klicken`);
console.log(`    (selbstsigniertes Zertifikat – nur lokal, kein Sicherheitsproblem)\n`);

// Start Express – "node server.js" als String, shell:true übernimmt den Rest
run('node', [path.join(__dirname, 'server.js')], 'server');

// SSL-Proxy etwas später starten damit Express schon läuft
setTimeout(() => {
  const bin = isWin ? 'local-ssl-proxy.cmd' : 'local-ssl-proxy';
  const proxyBin = path.join(__dirname, 'node_modules', '.bin', bin);
  run(proxyBin, [
    '--source', String(HTTPS_PORT),
    '--target', String(HTTP_PORT),
    '--hostname', 'localhost'
  ], 'ssl-proxy');
}, 1500);
