#!/usr/bin/env node
'use strict';
// Whalur prediction log — independent verifier. No dependencies, Node 18+.
//
// WHAT IT CHECKS. Whalur writes every prediction, signal and house-book trade
// decision to an append-only, hash-chained log, and publishes one anchor (root
// hash) per UTC day to a public git repository, each with signed timestamps
// from two outside timestamp authorities. This script re-does all the
// arithmetic itself, from the public API, and compares the result with the
// published anchors. It trusts nothing Whalur says about its own hashes.
//
//   node prediction-log-verify.js                  full audit of the whole chain
//   node prediction-log-verify.js --entry 1234     one entry (number or hash)
//   node prediction-log-verify.js --payload-file p.json --entry 1234
//                                                  check contents you were given against the log
// Options:
//   --api  https://api.whalur.com      the log's public API
//   --repo ./                          a clone of the anchors repository (default: this script's folder;
//                                      if it has no anchors/ folder the published-anchor checks are skipped)
//   --no-tsa                           skip the openssl timestamp-token checks
//
// Exit code 0 = everything matched, 1 = something did not.
//
// THE MATH
//   payload_hash = sha256(payload_json)
//   entry_hash   = sha256("whalur-plog-v1\n" + seq + "\n" + ts + "\n" + prev_hash + "\n" + payload_hash)
//   merkle_root  = leaf sha256(0x00||entry_hash), node sha256(0x01||left||right), odd node moves up, empty day = 64 zeros
//   anchor_hash  = sha256("whalur-plog-anchor-v1\n" + day + "\n" + first_seq + "\n" + last_seq + "\n" + entries
//                         + "\n" + chain_head + "\n" + merkle_root + "\n" + prev_anchor_hash)

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const ZERO = '0'.repeat(64);
const sha = (t) => crypto.createHash('sha256').update(t, 'utf8').digest('hex');
const shaB = (prefix, ...hex) => crypto.createHash('sha256').update(Buffer.concat([Buffer.from([prefix]), ...hex.map((h) => Buffer.from(h, 'hex'))])).digest('hex');
const entryHash = (e) => sha(`whalur-plog-v1\n${e.seq}\n${e.ts}\n${e.prev_hash}\n${e.payload_hash}`);
const anchorHash = (a) => sha(`whalur-plog-anchor-v1\n${a.anchor_day}\n${a.first_seq ?? ''}\n${a.last_seq ?? ''}\n${a.entries}\n${a.chain_head}\n${a.merkle_root}\n${a.prev_anchor_hash}`);
function merkleRoot(hashes) {
  if (!hashes.length) return ZERO;
  let level = hashes.map((h) => shaB(0, h));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? shaB(1, level[i], level[i + 1]) : level[i]);
    level = next;
  }
  return level[0];
}
function rootFromProof(hash, proof) {
  let h = shaB(0, hash);
  for (const s of proof) h = s.side === 'right' ? shaB(1, h, s.hash) : shaB(1, s.hash, h);
  return h;
}

function args() {
  const out = {};
  const a = process.argv.slice(2);
  for (let i = 0; i < a.length; i += 1) {
    if (!a[i].startsWith('--')) continue;
    const k = a[i].slice(2);
    if (i + 1 < a.length && !a[i + 1].startsWith('--')) { out[k] = a[i + 1]; i += 1; } else out[k] = true;
  }
  return out;
}

let failures = 0;
const ok = (m) => console.log(`  ok    ${m}`);
const bad = (m) => { failures += 1; console.log(`  FAIL  ${m}`); };
const note = (m) => console.log(`  note  ${m}`);

async function get(api, p) {
  const res = await fetch(`${api}${p}`, { headers: { accept: 'application/json' } });
  if (!res.ok) throw new Error(`${p} -> HTTP ${res.status}`);
  return res.json();
}

function loadPublished(repo) {
  const dir = path.join(repo, 'anchors');
  if (!fs.existsSync(dir)) return null;
  const out = new Map();
  for (const year of fs.readdirSync(dir)) {
    const yd = path.join(dir, year);
    if (!fs.statSync(yd).isDirectory()) continue;
    for (const f of fs.readdirSync(yd)) {
      if (f.endsWith('.json')) out.set(f.slice(0, -5), JSON.parse(fs.readFileSync(path.join(yd, f), 'utf8')));
    }
  }
  return out;
}

// The signed timestamp tokens beside an anchor: proof, from an outside
// authority, that the anchor hash existed at the token's time.
function checkTokens(repo, day, hash, skip) {
  const dir = path.join(repo, 'timestamps', day.slice(0, 4));
  if (skip || !fs.existsSync(dir)) return [];
  const out = [];
  for (const f of fs.readdirSync(dir).filter((x) => x.startsWith(`${day}.`) && x.endsWith('.tsr'))) {
    const file = path.join(dir, f);
    const v = spawnSync('openssl', ['ts', '-verify', '-digest', hash, '-sha256', '-in', file, '-CApath', '/etc/ssl/certs'], { encoding: 'utf8' });
    if (v.error) { note('openssl is not installed — timestamp tokens not checked'); return out; }
    const t = spawnSync('openssl', ['ts', '-reply', '-in', file, '-text'], { encoding: 'utf8' });
    const when = (/Time stamp: (.*)/.exec(t.stdout || '') || [])[1] || '?';
    const good = /Verification: OK/.test(`${v.stdout}${v.stderr}`);
    out.push({ file: f, good, when });
    if (!good) bad(`${day}: timestamp token ${f} does not verify for this anchor`);
  }
  return out;
}

async function full(api, repo, skipTsa) {
  console.log(`Auditing ${api}`);
  const { anchors: desc } = await get(api, '/api/public/prediction-log/anchors');
  const anchors = desc.slice().sort((a, b) => (a.anchor_day < b.anchor_day ? -1 : 1));

  console.log('1. Every entry: recompute its hash and its link to the entry before it');
  let prev = ZERO;
  let prevTs = '';
  let expect = 1;
  let after = 0;
  let count = 0;
  const days = new Map();
  for (;;) {
    const page = await get(api, `/api/public/prediction-log/entries?after=${after}&limit=1000`);
    if (!page.entries.length) break;
    for (const e of page.entries) {
      if (e.seq !== expect) bad(`entry ${expect} is missing (found ${e.seq})`);
      if (e.prev_hash !== prev) bad(`entry ${e.seq}: does not link to entry ${e.seq - 1}`);
      if (entryHash(e) !== e.entry_hash) bad(`entry ${e.seq}: its hash does not match its number, time and contents hash`);
      if (e.ts < prevTs) bad(`entry ${e.seq}: its time is earlier than the entry before it`);
      const day = e.ts.slice(0, 10);
      if (!days.has(day)) days.set(day, []);
      days.get(day).push(e);
      prev = e.entry_hash; prevTs = e.ts; expect = e.seq + 1; count += 1;
    }
    after = page.next_after;
    if (failures > 20) break;
  }
  if (!failures) ok(`${count} entries form one unbroken chain; head ${prev}`);

  console.log('2. Every daily anchor: recompute it from that day\'s entries');
  let prevAnchor = ZERO;
  let before = failures;
  for (const a of anchors) {
    const list = days.get(a.anchor_day) || [];
    if (a.prev_anchor_hash !== prevAnchor) bad(`${a.anchor_day}: anchor does not link to the day before`);
    if (anchorHash(a) !== a.anchor_hash) bad(`${a.anchor_day}: anchor hash does not match its fields`);
    if (list.length !== Number(a.entries)) bad(`${a.anchor_day}: anchor says ${a.entries} entries, the log has ${list.length}`);
    else if (merkleRoot(list.map((e) => e.entry_hash)) !== a.merkle_root) bad(`${a.anchor_day}: root hash does not match the day's entries`);
    if (list.length && list[list.length - 1].entry_hash !== a.chain_head) bad(`${a.anchor_day}: chain head is not the day's last entry`);
    prevAnchor = a.anchor_hash;
  }
  if (failures === before) ok(`${anchors.length} daily anchors match the entries of their days`);

  console.log('3. The published copy: compare with the anchors committed to the public repository');
  const published = loadPublished(repo);
  if (!published) note(`no anchors/ folder in ${repo} — clone the anchors repository and pass --repo to run this step`);
  else {
    before = failures;
    const byDay = new Map(anchors.map((a) => [a.anchor_day, a]));
    let tokens = 0;
    for (const [day, pub] of [...published].sort()) {
      const live = byDay.get(day);
      if (!live) { bad(`${day}: published in the repository but missing from the log`); continue; }
      if (live.anchor_hash !== pub.anchor_hash) { bad(`${day}: the log now gives ${live.anchor_hash} but ${pub.anchor_hash} was published — the day was changed after publication`); continue; }
      tokens += checkTokens(repo, day, pub.anchor_hash, skipTsa).filter((t) => t.good).length;
    }
    const pending = anchors.filter((a) => !published.has(a.anchor_day)).map((a) => a.anchor_day);
    if (failures === before) ok(`${published.size} published anchors match the log${tokens ? `; ${tokens} signed timestamp tokens verify` : ''}`);
    if (pending.length) note(`${pending.length} anchor(s) not in this copy of the repository yet: ${pending.slice(0, 5).join(', ')}${pending.length > 5 ? '…' : ''} (git pull, or wait for the hourly publish)`);
  }
}

async function one(api, repo, id, payloadFile, skipTsa) {
  const r = await get(api, `/api/public/prediction-log/entry/${encodeURIComponent(id)}`);
  const e = r.entry;
  console.log(`Entry ${e.seq} — ${e.kind}/${e.event}, logged ${e.ts}`);
  console.log(`  status: ${r.status} — ${r.status_text}`);
  const payload = payloadFile ? fs.readFileSync(payloadFile, 'utf8').replace(/\r?\n$/, '') : r.payload_json;
  if (payload === null || payload === undefined) note(r.payload_withheld || 'contents not public');
  else if (sha(payload) === e.payload_hash) { ok('the contents match the logged contents hash'); console.log(`  contents: ${payload}`); } else bad('these contents do NOT match the logged contents hash');
  if (entryHash(e) === e.entry_hash) ok('the entry hash matches its number, time, previous hash and contents hash'); else bad('the entry hash does not match');
  if (e.seq > 1) {
    const p = await get(api, `/api/public/prediction-log/entry/${e.seq - 1}`);
    if (p.entry.entry_hash === e.prev_hash) ok(`it links to entry ${e.seq - 1}`); else bad(`it does not link to entry ${e.seq - 1}`);
  }
  if (!r.anchor) { note('its day is not finished, so there is no daily anchor yet (anchors are made after midnight UTC)'); return; }
  if (rootFromProof(e.entry_hash, r.proof.path) === r.anchor.merkle_root) ok(`it is one of the ${r.proof.leaves} entries under the ${r.anchor.anchor_day} root hash`); else bad('its proof does not lead to the day\'s root hash');
  if (anchorHash(r.anchor) === r.anchor.anchor_hash) ok('the anchor hash matches the anchor fields'); else bad('the anchor hash does not match');
  const published = loadPublished(repo);
  if (!published) { note('pass --repo <clone of the anchors repository> to compare with the published anchor'); return; }
  const pub = published.get(r.anchor.anchor_day);
  if (!pub) note(`${r.anchor.anchor_day} is not in this copy of the repository yet`);
  else if (pub.anchor_hash === r.anchor.anchor_hash) {
    ok(`the published anchor for ${r.anchor.anchor_day} is the same: ${pub.anchor_hash}`);
    for (const t of checkTokens(repo, r.anchor.anchor_day, pub.anchor_hash, skipTsa)) if (t.good) ok(`signed timestamp ${t.file}: the anchor existed at ${t.when}`);
  } else bad(`the published anchor is ${pub.anchor_hash}, the log now says ${r.anchor.anchor_hash}`);
  if (r.status === 'unanchored') note('UNANCHORED: this record is older than the log. Nothing here proves the time it claims — only that it has not changed since it was logged.');
}

(async () => {
  const a = args();
  const api = String(a.api || 'https://api.whalur.com').replace(/\/$/, '');
  const repo = path.resolve(String(a.repo || __dirname));
  if (a.entry) await one(api, repo, a.entry, a['payload-file'], a['no-tsa'] === true);
  else await full(api, repo, a['no-tsa'] === true);
  console.log(failures ? `\nRESULT: ${failures} check(s) FAILED` : '\nRESULT: all checks passed');
  process.exit(failures ? 1 : 0);
})().catch((err) => { console.error(`could not finish: ${err.message}`); process.exit(2); });
