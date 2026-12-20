"""Shared helpers: configuration and Cloudflare token file."""
import json
import os

DEFAULT_CONFIG = "/etc/mail-dns-sync/config.json"


def load_config():
    path = os.environ.get("MAIL_DNS_SYNC_CONFIG", DEFAULT_CONFIG)
    with open(path) as f:
        cfg = json.load(f)
    if not cfg.get("domains"):
        raise SystemExit("config %s: no domains" % path)
    return cfg


def load_tokens(cfg):
    """Token file (root, mode 600), one line per token: CF_TOKEN_<SUFFIX>=<token>.
    Each token needs Zone -> DNS -> Edit for its zone only. Never printed."""
    tokens = {}
    with open(cfg.get("token_file", "/root/.cloudflare-mail-dns")) as f:
        for line in f:
            line = line.strip()
            if line.startswith("CF_TOKEN_") and "=" in line:
                k, v = line.split("=", 1)
                tokens[k[len("CF_TOKEN_"):]] = v.strip().strip('"').strip("'")
    return tokens
