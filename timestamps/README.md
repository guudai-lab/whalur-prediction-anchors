Signed RFC 3161 timestamp tokens for each day's `anchor_hash`: `YYYY/YYYY-MM-DD.digicert.tsr` and `YYYY/YYYY-MM-DD.sectigo.tsr`.

Check one yourself (the digest is the day's `anchor_hash`):

    openssl ts -verify -digest <anchor_hash> -sha256 -in 2026/2026-12-24.digicert.tsr -CApath /etc/ssl/certs
    openssl ts -reply -in 2026/2026-12-24.digicert.tsr -text | grep "Time stamp"
