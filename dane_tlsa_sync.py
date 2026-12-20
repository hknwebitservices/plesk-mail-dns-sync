#!/usr/bin/env python3
"""
dane_tlsa_sync.py - keep DANE TLSA (3 1 1) records in Cloudflare in step with
the key your mail server actually serves.

Why: Plesk (and many other setups) create a new private key on every Let's
Encrypt renewal. A TLSA "3 1 1" record pins that key, so after each renewal
DANE breaks and DANE-enforcing senders (for example Microsoft 365 / Exchange
Online) defer all mail to the domain until someone updates DNS by hand.

What it does, per domain in the config:
  1. Reads the public key served on port 25 (STARTTLS) of the local Postfix,
     with SNI = the MX host name. Connecting to 127.0.0.1 avoids DNS and avoids
     being banned by your own CrowdSec/fail2ban for repeated checks.
  2. Refuses empty or short key data (a failed handshake must never publish the
     SHA-256 of empty input, e3b0c442...).
  3. Adds a matching "3 1 1" TLSA record if none matches, and only then removes
     stale "3 1 1" records. DANE passes if ANY record matches, so there is
     never a gap.
  4. Retries Cloudflare 429/5xx and network errors; alarms (stderr, exit 1, so
     cron mails it) only after ALERT_AFTER failed runs in a row.

Run from cron as root, e.g. every 15 minutes:
    */15 * * * * /usr/bin/python3 /usr/local/sbin/dane_tlsa_sync.py >/dev/null

Configuration: see config.example.json (default path
/etc/mail-dns-sync/config.json, override with MAIL_DNS_SYNC_CONFIG).
Requires: Python 3.8+, openssl.
"""

import datetime
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

from common import load_config, load_tokens

API = "https://api.cloudflare.com/client/v4"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

CFG = load_config()
LOG = CFG.get("dane_log", "/var/log/dane-tlsa-sync.log")
STATE_DIR = CFG.get("dane_state_dir", "/var/lib/dane-tlsa-sync")
ALERT_AFTER = int(CFG.get("dane_alert_after", 3))


def log(msg):
    line = "%s %s" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), msg)
    try:
        with open(LOG, "a") as f:
            f.write(line + "\n")
    except Exception:
        pass
    print(line)


def err(msg):
    """Like log(), but also on stderr so cron mails it."""
    log(msg)
    print(msg, file=sys.stderr)


def current_spki(mx):
    """SHA-256 of the DER SubjectPublicKeyInfo served for `mx` on 127.0.0.1:25.
    Returns None if any step fails."""
    sc = subprocess.run(["openssl", "s_client", "-connect", "127.0.0.1:25", "-starttls", "smtp",
                         "-servername", mx], input=b"QUIT\n", capture_output=True, timeout=60)
    if b"-----BEGIN CERTIFICATE-----" not in sc.stdout:
        return None
    pk = subprocess.run(["openssl", "x509", "-noout", "-pubkey"], input=sc.stdout,
                        capture_output=True, timeout=30)
    if pk.returncode != 0 or b"-----BEGIN PUBLIC KEY-----" not in pk.stdout:
        return None
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pk.stdout,
                         capture_output=True, timeout=30)
    if der.returncode != 0 or len(der.stdout) < 64:
        return None
    h = hashlib.sha256(der.stdout).hexdigest()
    return None if h == EMPTY_SHA256 else h


def api(method, path, token, body=None, retries=3, backoff=5):
    data = json.dumps(body).encode() if body is not None else None
    last_err = None
    for attempt in range(retries):
        req = urllib.request.Request(API + path, data=data, method=method)
        req.add_header("Authorization", "Bearer " + token)
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            try:
                res = json.load(e)
            except Exception:
                res = {"success": False, "errors": []}
            res["errors"] = [{"message": "HTTP %s" % e.code}] + list(res.get("errors") or [])
            # 429 and 5xx are transient; bad token/permissions will not improve.
            if (e.code == 429 or e.code >= 500) and attempt < retries - 1:
                last_err = res
                time.sleep(backoff * (attempt + 1))
                continue
            return res
        except Exception as e:
            last_err = {"success": False, "errors": [{"message": str(e)}]}
            if attempt < retries - 1:
                time.sleep(backoff)
    return last_err


def is_311(d):
    return d.get("usage") == 3 and d.get("selector") == 1 and d.get("matching_type") == 1


def list_tlsa(zone, rr, token):
    r = api("GET", "/zones/%s/dns_records?type=TLSA&name=%s" % (zone, rr), token)
    if not r.get("success"):
        return None, r.get("errors")
    return r["result"], None


def sync_domain(dom, token):
    """Returns None on success, otherwise an error message."""
    name, zone, mx = dom["name"], dom["zone_id"], dom["mx"]
    rr = "_25._tcp." + mx
    cur = current_spki(mx)
    if not cur:
        return "could not read a valid SPKI hash for %s from 127.0.0.1:25" % mx

    records, errors = list_tlsa(zone, rr, token)
    if records is None:
        return "TLSA list failed: %s" % errors

    if any(is_311(r["data"]) and r["data"].get("certificate", "").lower() == cur for r in records):
        log("[%s] OK: TLSA already matches current key %s" % (name, cur))
    else:
        body = {"type": "TLSA", "name": rr, "ttl": 300,
                "data": {"usage": 3, "selector": 1, "matching_type": 1, "certificate": cur}}
        res = api("POST", "/zones/%s/dns_records" % zone, token, body)
        if not res.get("success"):
            return "add failed: %s" % res.get("errors")
        log("[%s] ADDED TLSA 3 1 1 %s" % (name, cur))

    # Remove stale records only after the current one is present.
    for r in (list_tlsa(zone, rr, token)[0] or []):
        d = r["data"]
        if is_311(d) and d.get("certificate", "").lower() != cur:
            res = api("DELETE", "/zones/%s/dns_records/%s" % (zone, r["id"]), token)
            if res.get("success"):
                log("[%s] REMOVED stale TLSA 3 1 1 %s" % (name, d.get("certificate")))
            else:
                log("[%s] WARN: delete %s failed: %s" % (name, r["id"], res.get("errors")))
    return None


def record_result(name, msg):
    """Count consecutive failures; alarm from ALERT_AFTER on. False = failed run."""
    path = os.path.join(STATE_DIR, name + ".fails")
    try:
        prev = int(open(path).read().strip() or 0)
    except Exception:
        prev = 0
    if msg is None:
        if prev:
            log("[%s] RECOVERED after %d failed run(s)" % (name, prev))
            try:
                os.remove(path)
            except Exception:
                pass
        return True
    n = prev + 1
    try:
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        with open(path, "w") as f:
            f.write(str(n))
    except Exception as e:
        err("[%s] ERROR: cannot write state %s: %s" % (name, path, e))
    if n >= ALERT_AFTER:
        err("[%s] ERROR (%d runs in a row): %s" % (name, n, msg))
        return False
    log("[%s] WARN (transient %d/%d, no alarm yet): %s" % (name, n, ALERT_AFTER, msg))
    return True


def main():
    tokens = load_tokens(CFG)
    ok = True
    for dom in CFG["domains"]:
        if not dom.get("mx"):
            continue
        tok = tokens.get(dom["token"])
        if not tok:
            err("[%s] ERROR: no token CF_TOKEN_%s in token file" % (dom["name"], dom["token"]))
            ok = False
            continue
        if not record_result(dom["name"], sync_domain(dom, tok)):
            ok = False
    return ok


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
