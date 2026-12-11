#!/usr/bin/env python3
"""Android version: run in
Pydroid 3 or Termux, use it in
your phone's browser.
Standard library only. Secret
values are never displayed or
saved.
"""
import html
import queue
import re
import secrets
import urllib.error
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

PATHS = [
    "/.env", "/.env.local",
    "/.env.production",
    "/.env.development",
    "/.env.staging",
    "/.env.backup", "/.env.bak",
    "/.env.old",
    "/api/.env", "/app/.env",
    "/backend/.env", "/public/.env",
]
VERIFY_PATH = "/.well-known/envcheck.txt"
TOKEN_FILE = Path(__file__).with_name("envcheck_token.txt")
# Kept so it survives Android closing the app
if not TOKEN_FILE.exists():
    TOKEN_FILE.write_text("envcheck-" + secrets.token_hex(16))
TOKEN = TOKEN_FILE.read_text().strip()

ADVICE = r"""
HOW TO PROTECT YOUR SITE
If a file was exposed, assume the
secrets are stolen:
1. Change every password, API
key and token in it. Blocking the
file is not enough.
2. Check server, database and
cloud billing logs for unfamiliar
activity.
3. Remove the file from the web
folder and from Git history.

Block hidden files
Nginx (inside the server block,
above other regex locations):
location ~ /\.(?!well-known) { deny all; return 404; }

Apache 2.4 (.htaccess or
virtual host):
<FilesMatch "^\.env">
Require all denied
</FilesMatch>

Prevent it happening again
- Keep .env outside the
document root. Point the web
server at public/ or dist/.
- Add .env and .env.* to
.gitignore and .dockerignore.
- Store production secrets in
your host's environment settings
or a secrets manager.
- Never put secrets in frontend variables (VITE_,
NEXT_PUBLIC_, REACT_APP_).
- Turn off directory listing
and add a secret scanner to your
CI pipeline.
"""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects, so
    we only talk to the verified
    host."""
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def clean_domain(text):
    host = re.sub(r"^https?://", "",
                  text.strip().lower()).split("/")[0]
    if not re.fullmatch(r"([a-z0-9-]+\.)+([a-z]{2,}|xn--[a-z0-9-]+)", host):
        raise ValueError("Enter a domain like example.com")
    return host


def fetch(url):
    request = urllib.request.Request(
        url, headers={"User-Agent": "env-selfcheck/1.0"})
    try:
        with OPENER.open(request, timeout=8) as response:
            return response.status, response.read(4096).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, ""


def looks_like_env(body):
    if body.lstrip().startswith(("<", "{")):  # HTML or JSON error pages
        return False
    return bool(re.search(r"^\s*(export\s+)?[A-Za-z_]\w*\s*=", body, re.M))


def scan(host, out):
    """Runs in a background
    thread and reports through the
    queue."""
    try:
        status, body = fetch(f"https://{host}{VERIFY_PATH}")
        if status != 200 or body.strip() != TOKEN:
            out.put(("bad",
                     f"Ownership not verified (HTTP {status}). Upload the "
                     "verification file shown above, then try again.\n"))
            return
        out.put(("good", "Ownership verified. Scanning...\n"))

        found = unknown = 0
        for scheme in ("https", "http"):
            for path in PATHS:
                url = f"{scheme}://{host}{path}"
                try:
                    status, body = fetch(url)
                except (OSError, ValueError) as error:
                    unknown += 1
                    out.put(("warn", f"COULD NOT CHECK {url} ({error})\n"))
                    continue
                if status == 200 and looks_like_env(body):
                    found += 1
                    out.put(("bad", f"EXPOSED {url}\n"))
                elif status == 429 or status >= 500:
                    unknown += 1
                    out.put(("warn", f"COULD NOT CHECK {url} (HTTP {status})\n"))
                else:
                    out.put(("plain", f"Not exposed {url} (HTTP {status})\n"))

        if found:
            out.put(("bad", f"\n{found} exposed file(s). Act now.\n"))
        elif unknown:
            out.put(("warn", f"\nNothing found, but {unknown} check(s) failed.\n"))
        else:
            out.put(("good", "\nNo exposed .env files at the tested paths.\n"))
        out.put(("plain", ADVICE))
    except (OSError, ValueError) as error:
        out.put(("bad", f"Could not reach the site over HTTPS: {error}\n"))
    finally:
        out.put(("done", ""))


PAGE = """<!doctype html><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SmilerCorp .env Exposure Checker</title>
<style>
:root{color-scheme:light dark}
body{font:17px/1.5 sans-serif;margin:16px}
code,pre{white-space:pre-wrap;overflow-wrap:anywhere}
code{display:block;padding:10px;border:1px dashed;user-select:all}
input,button{box-sizing:border-box;width:100%;font-size:18px;padding:12px;margin:6px 0}
.bad{color:#d32f2f}.good{color:#2e8b47}.warn{color:#b26a00}
.brand{font-weight:900;font-size:34px;letter-spacing:2px;text-align:center;margin:8px 0 0}
.credit{text-align:center;font-size:14px;opacity:.7;margin-bottom:12px}
</style>
<div class="brand">¿SmilerCorp¿</div>
<div class="credit">Developed by Tendai James Mumba</div>
<h2>Is your .env file public?</h2>
<p>1. Create this file on your website:</p><code>__PATH__</code>
<p>containing exactly:</p>
<code>__TOKEN__</code>
<p>2. Enter your domain:</p>
<form onsubmit="b.disabled=true;b.textContent='Scanning, please wait...'">
<input name="domain" placeholder="example.com" inputmode="url"
autocapitalize="none" required>
<label style="display:block;margin:10px 0">
<input type="checkbox" name="consent" value="1" required style="width:auto">
I own this site or have written permission to test it.</label>
<button id="b">Scan my site</button></form>
<pre>__RESULT__</pre>"""


def run_check(domain, consent):
    out = queue.Queue()
    if not consent:
        out.put(("bad", "Tick the box to confirm you own this site or have "
                        "written permission to test it.\n"))
    else:
        try:
            scan(clean_domain(domain), out)
        except (ValueError, OSError) as error:
            out.put(("bad", str(error)))
    lines = []
    while not out.empty():
        tag, text = out.get()
        lines.append(f'<span class="{tag}">{html.escape(text)}</span>')
    return "".join(lines)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        query = parse_qs(urlparse(self.path).query)
        domain = query.get("domain", [""])[0]
        consent = query.get("consent")
        result = run_check(domain, bool(consent)) if domain else ""
        page = (PAGE.replace("__PATH__", VERIFY_PATH)
                    .replace("__TOKEN__", TOKEN)
                    .replace("__RESULT__", result))
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(page.encode())

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 8765), Handler)
    print("Open http://127.0.0.1:8765 in your browser")
    webbrowser.open("http://127.0.0.1:8765")
    server.serve_forever()