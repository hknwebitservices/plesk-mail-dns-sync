#!/usr/bin/env python3
"""
mta_sts_sync.py - publish and monitor MTA-STS for domains whose DNS is at
Cloudflare and whose web server is Plesk (or any server with a per-host webroot).

Per domain with "mta_sts": true:
  1. Ensures an A record mta-sts.<domain> -> server_ip (DNS only, not proxied).
  2. Reads the domain's MX from two public resolvers (1.1.1.1 and 8.8.8.8; only
     if both agree) and writes /.well-known/mta-sts.txt (mode enforce,
     max_age one week, CRLF line endings). A changed MX rewrites the policy.
  3. Fetches the policy over HTTPS with full certificate validation. Only if
     that works and the content matches does it set or renew the
     _mta-sts TXT record id - otherwise senders would fetch a broken policy.
     On failure the old TXT stays and an error is reported.
  4. Checks STARTTLS (chain + host name) on every MX and the remaining
     validity of the MX and mta-sts certificates; below mta_sts_warn_days
     it reports an error. Also warns if no TLS-RPT record exists.

Output: routine goes to the log; real problems go to stderr with exit 1, so
cron mails them. Usage: mta_sts_sync.py [--dry]  (--dry: check only, write nothing)
Test hooks: MTA_STS_WARN_DAYS=100 (force a certificate warning),
MTA_STS_TEST_MX=<host> together with --dry (simulate an MX change).
The Plesk subdomain mta-sts.<domain> with a certificate must exist first.
Requires: Python 3.8+, openssl, dig.
"""
import datetime
import json
import os
import smtplib
import socket
import ssl
import subprocess
import sys
import urllib.request

from common import load_config, load_tokens

API = "https://api.cloudflare.com/client/v4"
CFG = load_config()
TOKENS = load_tokens(CFG)
LOG = CFG.get("mta_sts_log", "/var/log/mta-sts-sync.log")
IP = CFG["server_ip"]
WEBROOT = CFG.get("webroot_template", "/var/www/vhosts/{domain}/mta-sts.{domain}")
WARN_DAYS = int(os.environ.get("MTA_STS_WARN_DAYS", CFG.get("mta_sts_warn_days", 21)))
MAX_AGE = 604800
DRY = "--dry" in sys.argv
TEST_MX = os.environ.get("MTA_STS_TEST_MX") if DRY else None
problems = []


def log(msg):
    line = "%s %s" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), msg)
    try:
        with open(LOG, "a") as f:
            f.write(line + "\n")
    except Exception:
        pass
    if DRY:
        print(line)


def err(msg):
    log("ERROR " + msg)
    problems.append(msg)
    print(msg, file=sys.stderr)


def cf(d, method, path, data=None):
    tok = TOKENS.get(d["token"])
    if not tok:
        raise RuntimeError("no token CF_TOKEN_%s in token file" % d["token"])
    req = urllib.request.Request("%s/zones/%s/dns_records%s" % (API, d["zone_id"], path), method=method,
                                 data=json.dumps(data).encode() if data else None,
                                 headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
    r = json.load(urllib.request.urlopen(req, timeout=20))
    if not r.get("success"):
        raise RuntimeError("Cloudflare: %s" % r.get("errors"))
    return r["result"]


def dig(name, typ):
    """Answer from two public resolvers; None unless both agree."""
    res = []
    for srv in ("1.1.1.1", "8.8.8.8"):
        p = subprocess.run(["dig", "+short", "+time=5", "+tries=2", typ, name, "@" + srv],
                           capture_output=True, text=True)
        if p.returncode != 0:
            return None
        res.append(sorted(x.strip() for x in p.stdout.splitlines() if x.strip()))
    return res[0] if res[0] == res[1] else None


def days_left(der_cert):
    pem = ssl.DER_cert_to_PEM_cert(der_cert)
    p = subprocess.run(["openssl", "x509", "-noout", "-enddate"], input=pem, capture_output=True, text=True)
    end = datetime.datetime.strptime(p.stdout.strip().split("=", 1)[1],
                                     "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
    return (end - datetime.datetime.now(datetime.timezone.utc)).days


def check_mx(mx):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    s = smtplib.SMTP(mx, 25, timeout=30, local_hostname=socket.getfqdn())
    try:
        s.ehlo()
        s.starttls(context=ctx)  # validates chain and host name
        return days_left(s.sock.getpeercert(binary_form=True))
    finally:
        try:
            s.quit()
        except Exception:
            pass


def fetch_policy(host):
    ctx = ssl.create_default_context()
    # Connect straight to the server IP (a local resolver may cache negative
    # answers); SNI and certificate check use the real host name.
    raw = socket.create_connection((IP, 443), timeout=20)
    s = ctx.wrap_socket(raw, server_hostname=host)
    try:
        s.sendall(("GET /.well-known/mta-sts.txt HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n"
                   "User-Agent: mta-sts-sync\r\n\r\n" % host).encode())
        data = b""
        while True:
            b = s.recv(65536)
            if not b:
                break
            data += b
        days = days_left(s.getpeercert(binary_form=True))
    finally:
        s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    status = head.split(b"\r\n", 1)[0]
    if b" 200 " not in status + b" ":
        raise RuntimeError("HTTP status %r" % status.decode(errors="replace"))
    if b"text/plain" not in head.lower():
        raise RuntimeError("Content-Type is not text/plain")
    return body.decode(), days


def sync(d):
    name = d["name"]
    host = "mta-sts." + name
    root = WEBROOT.format(domain=name)
    if not os.path.isdir(root):
        err("%s: webroot for %s missing (%s)" % (name, host, root))
        return
    # 1. A record
    a = cf(d, "GET", "?type=A&name=" + host)
    if not a or a[0]["content"] != IP or a[0].get("proxied"):
        log("%s: set A record %s -> %s" % (name, host, IP))
        if not DRY:
            body = {"type": "A", "name": host, "content": IP, "ttl": 1, "proxied": False,
                    "comment": "MTA-STS (mta_sts_sync.py)"}
            cf(d, "PUT", "/" + a[0]["id"], body) if a else cf(d, "POST", "", body)
    # 2. Policy from MX
    mx = ["10 %s." % TEST_MX] if TEST_MX else dig(name, "MX")
    if not mx:
        err("%s: MX not resolvable consistently - policy unchanged" % name)
        return
    hosts = sorted(x.split()[-1].rstrip(".").lower() for x in mx)
    policy = ("version: STSv1\r\nmode: enforce\r\n" + "".join("mx: %s\r\n" % h for h in hosts)
              + "max_age: %d\r\n" % MAX_AGE)
    f = os.path.join(root, ".well-known", "mta-sts.txt")
    old = open(f, newline="").read() if os.path.exists(f) else None
    changed = old != policy
    if changed:
        log("%s: new policy (MX %s)" % (name, ", ".join(hosts)))
        if not DRY:
            os.makedirs(os.path.dirname(f), exist_ok=True)
            st = os.stat(root)
            tmp = f + ".new"
            with open(tmp, "w", newline="") as fh:
                fh.write(policy)
            os.chown(tmp, st.st_uid, st.st_gid)
            os.chmod(tmp, 0o644)
            os.chown(os.path.dirname(f), st.st_uid, st.st_gid)
            os.chmod(os.path.dirname(f), 0o755)
            os.replace(tmp, f)
    # 3. Fetch over HTTPS
    try:
        body, days = fetch_policy(host)
    except Exception as e:
        err("%s: policy not reachable via https://%s: %s - TXT unchanged" % (name, host, e))
        return
    if body != policy and not DRY:
        err("%s: served policy differs from file - TXT unchanged" % name)
        return
    if days < WARN_DAYS:
        err("%s: certificate of %s expires in %d days" % (name, host, days))
    log("%s: policy ok, certificate %s valid for %d more days" % (name, host, days))
    # TXT only now, after a successful fetch
    t = [r for r in cf(d, "GET", "?type=TXT&name=_mta-sts." + name) if "v=STSv1" in r["content"]]
    if changed or not t:
        nid = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
        val = '"v=STSv1; id=%s"' % nid
        log("%s: TXT _mta-sts id=%s" % (name, nid))
        if not DRY:
            body = {"type": "TXT", "name": "_mta-sts." + name, "content": val, "ttl": 1,
                    "comment": "MTA-STS (mta_sts_sync.py)"}
            cf(d, "PUT", "/" + t[0]["id"], body) if t else cf(d, "POST", "", body)
            for extra in t[1:]:
                cf(d, "DELETE", "/" + extra["id"])
    if not dig("_smtp._tls." + name, "TXT"):
        err("%s: no TLS-RPT record _smtp._tls (no reports)" % name)
    # 4. MX certificates
    for h in hosts:
        try:
            dl = check_mx(h)
        except Exception as e:
            err("%s: STARTTLS on %s:25 failed (certificate/host name/TLS): %s" % (name, h, e))
            continue
        if dl < WARN_DAYS:
            err("%s: certificate of %s expires in %d days - MTA-STS/DANE senders will reject mail" % (name, h, dl))
        else:
            log("%s: %s STARTTLS ok, certificate valid for %d more days" % (name, h, dl))


for d in CFG["domains"]:
    if not d.get("mta_sts"):
        continue
    try:
        sync(d)
    except Exception as e:
        err("%s: unexpected error: %s" % (d["name"], e))
sys.exit(1 if problems else 0)
