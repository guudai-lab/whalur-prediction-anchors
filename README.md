# Whalur prediction log: daily anchors

**What this is.** [Whalur](https://whalur.com) is a research engine that makes market
predictions and runs paper-trading books. Every prediction, signal and house-book trade
decision it makes is written, at the moment it is made, to an append-only log in which each
entry contains the hash of the entry before it. This repository holds the **daily anchor**
of that log: one hash per UTC day that commits to everything logged up to and including
that day.

**What it is for.** So that anyone, in particular a fund doing due diligence, can check
that a Whalur prediction **existed at the time it claims** and **was not edited
afterwards**, without taking Whalur's word for it.

This repository contains hashes, counts and dates only. No predictions, no symbols, no
customer data. All trading referred to is paper trading.

## What is in here

| Path | What |
|---|---|
| `anchors/YYYY/YYYY-MM-DD.json` | the anchor for one finished UTC day; written once, never changed |
| `anchors.csv` | the same anchors, one line per day |
| `timestamps/YYYY/YYYY-MM-DD.digicert.tsr`, `.sectigo.tsr` | RFC 3161 timestamp tokens: DigiCert and Sectigo each sign "this anchor hash existed at this time" |
| `heads.csv` | the head of the chain seen each hour, between daily anchors |
| `verify.js` | a script with no dependencies that re-checks everything |
| `publish.js` | the script that writes this repository (runs hourly on a machine that is not the Whalur server) |
| `ALERTS.md` | exists only if the log ever disagreed with an anchor already published here |

## Check it yourself

    git clone https://github.com/guudai-lab/whalur-prediction-anchors.git
    cd whalur-prediction-anchors
    node verify.js                 # re-hash the whole chain and compare with these anchors and timestamps
    node verify.js --entry 1234    # one entry, by number or hash

Needs Node 18 or newer; `openssl` for the timestamp tokens. Or use the page:
<https://whalur.com/verify>.

`verify.js` downloads the public skeleton of the log (number, time and hashes of every
entry) from `https://api.whalur.com`, recomputes every hash itself, rebuilds each day's
anchor, and compares it with the copy in this repository and with the signed timestamps.

## The arithmetic

    payload_hash = sha256(payload_json)                      the exact text of the entry
    entry_hash   = sha256("whalur-plog-v1\n" + seq + "\n" + ts + "\n" + prev_hash + "\n" + payload_hash)
    prev_hash    = entry_hash of entry seq-1 (64 zeros for entry 1)

    merkle_root  = Merkle tree over the day's entry_hash values in seq order
                   leaf = sha256(0x00 || entry_hash bytes), node = sha256(0x01 || left || right)
                   an odd node moves up unchanged; a day with no entries = 64 zeros
    anchor_hash  = sha256("whalur-plog-anchor-v1\n" + day + "\n" + first_seq + "\n" + last_seq + "\n"
                          + entries + "\n" + chain_head + "\n" + merkle_root + "\n" + prev_anchor_hash)

Change, delete or insert one entry in a published day and its `entry_hash`, every later
`entry_hash`, the day's `merkle_root` and its `anchor_hash` all change, and no longer match
the file here or the token signed by the timestamp authorities.

## What this proves, and what it does not

- **Proves:** an entry in an anchored day existed no later than the time on that day's
  timestamp tokens, and has not changed since.
- **Does not prove** anything about records made before the log began
  (2026-12-24 19:45 UTC). Those were added to the log so they cannot be edited from then
  on, but they are marked **unanchored**: the dates they claim are not proven, and the
  verify page and script say so.
- **Does not say** whether a prediction was right. For results see
  <https://whalur.com/scorecard>.
- Precision is one UTC day (about an hour, using `heads.csv`).

## Why git plus RFC 3161

Both are free. A public repository lets anyone keep their own copy, so history cannot be
rewritten quietly. Commit dates alone can be set by the committer, so each anchor also
carries timestamp tokens signed by two independent commercial certificate authorities,
which can be checked offline with `openssl ts -verify`.
