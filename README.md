# plesk-mail-dns-sync

Two small cron scripts that keep **DANE (TLSA)** and **MTA-STS** working on a
Plesk mail server whose DNS is hosted at **Cloudflare**.

## The problem

- **DANE breaks on every certificate renewal.** Plesk creates a new private key
  each time Let's Encrypt renews the mail certificate. A TLSA `3 1 1` record
  pins that key, so after the renewal DANE-validating senders such as
  Microsoft 365 / Exchange Online defer all mail to your domain until the
  record is updated by hand.
- **Plesk has no MTA-STS support**, and with DNS at Cloudflare there is no
  wildcard certificate for an `mta-sts.` host out of the box.

## What the scripts do

| Script | Job |
|---|---|
| `dane_tlsa_sync.py` | Reads the key Postfix actually serves (127.0.0.1:25, STARTTLS, SNI = MX name), adds a matching TLSA `3 1 1` record at Cloudflare, then removes stale ones. Never publishes a hash of empty data. Retries Cloudflare 429/5xx; alarms only after 3 failed runs in a row. |
| `mta_sts_sync.py` | Ensures the `mta-sts.` A record, writes the policy from the current MX, fetches it over HTTPS with full validation, and only then sets or renews the `_mta-sts` TXT id. Checks STARTTLS and certificate lifetime on every MX and warns if TLS-RPT is missing. `--dry` checks without writing. |

Both log routine runs to a file and print only real problems to stderr with
exit code 1, so cron mails you only when something needs attention.

## Setup

1. Copy `common.py`, both scripts and `config.example.json` to the server, e.g.
   `/usr/local/sbin/`, and create `/etc/mail-dns-sync/config.json` from the
   example (zone IDs from the Cloudflare dashboard).
2. Create one Cloudflare API token per zone with **Zone → DNS → Edit** for that
   zone only. Put them into the token file (root, `chmod 600`):

   ```
   CF_TOKEN_EXAMPLE=...
   ```
3. For MTA-STS: create the subdomain `mta-sts.<domain>` in Plesk with a
   Let's Encrypt certificate, and a TLS-RPT record
   `_smtp._tls.<domain> TXT "v=TLSRPTv1; rua=mailto:postmaster@<domain>"`.
4. Test: `python3 mta_sts_sync.py --dry` and `python3 dane_tlsa_sync.py`.
5. Cron (root):

   ```
   */15 * * * * /usr/bin/python3 /usr/local/sbin/dane_tlsa_sync.py >/dev/null
   40 5 * * *   /usr/bin/python3 /usr/local/sbin/mta_sts_sync.py
   ```

Check DANE afterwards:

```
openssl s_client -connect mail.example.com:25 -starttls smtp \
  -dane_tlsa_domain mail.example.com \
  -dane_tlsa_rrdata "$(dig +short TLSA _25._tcp.mail.example.com)"
# -> Verify return code: 0 (ok)
```

## Notes

- Do not run many STARTTLS checks against your own public IP: CrowdSec or
  fail2ban may ban the server itself. That is why the DANE script connects to
  127.0.0.1.
- Requirements: Python 3.8+, `openssl`, `dig` (dnsutils). No extra packages.
- Tested on Debian with Plesk Obsidian and Postfix.
- Try `--dry` and a test domain first. The scripts change DNS records; a wrong
  zone ID or token scope can affect mail delivery for your domain.

## License and support

MIT, see `LICENSE`. Provided as is, without warranty and without support.
Use at your own risk. Issues and pull requests are welcome but may not be
answered.

Made by [HKN Web & IT Services](https://hknit.de), Esslingen am Neckar,
Germany ([Impressum](https://hknit.de/impressum/)).
