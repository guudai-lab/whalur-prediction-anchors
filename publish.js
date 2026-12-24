#!/usr/bin/env node
'use strict';
// Whalur prediction log — the publisher. Runs hourly on a machine that is NOT
// the Whalur server (Lab1; the prod box has no outbound internet at all).
//
// WHAT IT DOES. Reads the log's daily anchors from the public API and commits
// each new one to a public git repository, with a signed timestamp token for
// the anchor hash from two outside timestamp authorities (RFC 3161: DigiCert
// and Sectigo — free, no account). It also notes the current head of the chain
// each hour. After that, the day is fixed: if Whalur ever changed, removed or
// added an entry in a published day, the recomputed anchor would stop matching
// the copy here and the token signed by the outside authority.
//
// IT NEVER REWRITES. A day already in the repository is compared, not
// replaced. If the API ever disagrees with a published day, the script leaves
// the published file alone, appends to ALERTS.md and exits 3 — that
// disagreement is the alarm this whole thing exists to raise.
//
//   node prediction-log-publish.js [--repo DIR] [--api URL] [--no-push] [--no-tsa]
//
// The repository holds only hashes, counts and dates — no predictions, no
// symbols, no customer data. No dependencies; needs git and openssl.

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const TSAS = [
  { name: 'digicert', url: 'http://timestamp.digicert.com' },
  { name: 'sectigo', url: 'http://timestamp.sectigo.com' },
];
const CSV_HEAD = 'anchor_day,entries,first_seq,last_seq,chain_head,merkle_root,prev_anchor_hash,anchor_hash\n';
const FIELDS = ['anchor_day', 'entries', 'first_seq', 'last_seq', 'chain_head', 'merkle_root', 'prev_anchor_hash', 'anchor_hash', 'created_ts'];

const argv = process.argv.slice(2);
const flag = (n) => argv.includes(`--${n}`);
const opt = (n, d) => (argv.includes(`--${n}`) ? argv[argv.indexOf(`--${n}`) + 1] : d);
const repo = path.resolve(opt('repo', __dirname));
const api = String(opt('api', 'https://api.whalur.com')).replace(/\/$/, '');
const stamp = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
const log = (m) => console.log(`${stamp()} [anchors-publish] ${m}`);

function git(...a) {
  const r = spawnSync('git', ['-C', repo, ...a], { encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`git ${a.join(' ')}: ${(r.stderr || r.stdout || '').trim().slice(0, 300)}`);
  return r.stdout.trim();
}

async function getJson(p) {
  const res = await fetch(`${api}${p}`, { headers: { accept: 'application/json' } });
  if (!res.ok) throw new Error(`${p} -> HTTP ${res.status}`);
  return res.json();
}

// One RFC 3161 token for a sha256 hex digest; verified before it is kept.
async function timestampToken(tsa, hex, outFile) {
  const tmp = `${outFile}.tsq`;
  try {
    const q = spawnSync('openssl', ['ts', '-query', '-digest', hex, '-sha256', '-cert', '-no_nonce', '-out', tmp], { encoding: 'utf8' });
    if (q.status !== 0) throw new Error(`openssl ts -query failed: ${(q.stderr || '').trim().slice(0, 200)}`);
    const res = await fetch(tsa.url, { method: 'POST', headers: { 'content-type': 'application/timestamp-query' }, body: fs.readFileSync(tmp), signal: AbortSignal.timeout(30000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    fs.writeFileSync(outFile, Buffer.from(await res.arrayBuffer()));
    const v = spawnSync('openssl', ['ts', '-verify', '-digest', hex, '-sha256', '-in', outFile, '-CApath', '/etc/ssl/certs'], { encoding: 'utf8' });
    if (!/Verification: OK/.test(`${v.stdout}${v.stderr}`)) throw new Error('the token did not verify');
    return true;
  } catch (err) {
    try { fs.unlinkSync(outFile); } catch { /* never written */ }
    log(`timestamp from ${tsa.name} failed for ${path.basename(outFile)} — ${err.message} (will retry next run)`);
    return false;
  } finally {
    try { fs.unlinkSync(tmp); } catch { /* never written */ }
  }
}

async function main() {
  if (!fs.existsSync(path.join(repo, '.git'))) throw new Error(`${repo} is not a git clone of the anchors repository`);
  if (!flag('no-push')) git('pull', '--ff-only', '--quiet');

  const { anchors } = await getJson('/api/public/prediction-log/anchors');
  anchors.sort((a, b) => (a.anchor_day < b.anchor_day ? -1 : 1));
  const csvFile = path.join(repo, 'anchors.csv');
  if (!fs.existsSync(csvFile)) fs.writeFileSync(csvFile, CSV_HEAD);

  let alerts = 0;
  const added = [];
  let tokens = 0;
  for (const a of anchors) {
    const year = a.anchor_day.slice(0, 4);
    const file = path.join(repo, 'anchors', year, `${a.anchor_day}.json`);
    if (fs.existsSync(file)) {
      const pub = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (pub.anchor_hash !== a.anchor_hash) {
        alerts += 1;
        const line = `- ${stamp()} — **${a.anchor_day} CHANGED AFTER PUBLICATION.** Published anchor \`${pub.anchor_hash}\`; the API now reports \`${a.anchor_hash}\`. The published file was left as it was.\n`;
        const alertFile = path.join(repo, 'ALERTS.md');
        const have = fs.existsSync(alertFile) ? fs.readFileSync(alertFile, 'utf8') : '# Alerts\n\nWritten by the publisher when the log disagrees with an anchor already published here.\n\n';
        if (!have.includes(`the API now reports \`${a.anchor_hash}\``)) fs.writeFileSync(alertFile, have + line);
        log(`ALERT: ${a.anchor_day} no longer matches its published anchor`);
        continue;
      }
    } else {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      const row = {};
      for (const k of FIELDS) row[k] = a[k] ?? null;
      fs.writeFileSync(file, `${JSON.stringify(row, null, 2)}\n`);
      fs.appendFileSync(csvFile, `${[a.anchor_day, a.entries, a.first_seq ?? '', a.last_seq ?? '', a.chain_head, a.merkle_root, a.prev_anchor_hash, a.anchor_hash].join(',')}\n`);
      added.push(a);
    }
    if (!flag('no-tsa')) {
      for (const tsa of TSAS) {
        const out = path.join(repo, 'timestamps', year, `${a.anchor_day}.${tsa.name}.tsr`);
        if (fs.existsSync(out)) continue;
        fs.mkdirSync(path.dirname(out), { recursive: true });
        if (await timestampToken(tsa, a.anchor_hash, out)) tokens += 1;
      }
    }
  }

  // The head of the chain right now — an hourly marker between daily anchors.
  const sum = await getJson('/api/public/prediction-log');
  const headFile = path.join(repo, 'heads.csv');
  if (!fs.existsSync(headFile)) fs.writeFileSync(headFile, 'seen_at,seq,entry_hash,entry_ts\n');
  const lastHead = fs.readFileSync(headFile, 'utf8').trim().split('\n').pop();
  let headMoved = false;
  if (sum.head && sum.head.seq > 0 && !lastHead.includes(`,${sum.head.seq},${sum.head.entry_hash},`)) {
    fs.appendFileSync(headFile, `${stamp()},${sum.head.seq},${sum.head.entry_hash},${sum.head.ts}\n`);
    headMoved = true;
  }

  git('add', '-A');
  const dirty = spawnSync('git', ['-C', repo, 'diff', '--cached', '--quiet']).status !== 0;
  if (dirty) {
    const msg = alerts ? `ALERT: ${alerts} published day(s) no longer match the log`
      : added.length ? `anchor ${added.map((a) => a.anchor_day).join(', ')}${added.length === 1 ? ` ${added[0].anchor_hash}` : ''}`
        : tokens ? `timestamp tokens (${tokens})` : `head ${sum.head.seq} ${sum.head.entry_hash}`;
    git('-c', 'user.name=Guud Lab', '-c', 'user.email=lab@guud.ai', 'commit', '--quiet', '-m', msg);
    if (!flag('no-push')) git('push', '--quiet', 'origin', 'HEAD');
    log(`${msg}${flag('no-push') ? ' (not pushed)' : ''}`);
  } else log(`nothing new (${anchors.length} anchors published, head ${sum.head.seq}${headMoved ? '' : ' unchanged'})`);
  process.exit(alerts ? 3 : 0);
}

main().catch((err) => { log(`failed: ${err.message}`); process.exit(1); });
