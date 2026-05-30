#!/usr/bin/env python3
"""gen-secret: HTTP -> systemd-creds encryption oracle.

Listens on :8765. POST /gen with form data {name, generator, n}; returns
a single line of base64-encoded ciphertext that the surrounding
container's systemd can decrypt at unit-start with
LoadCredentialEncrypted=.

Plaintext exists only as locally-scoped bytes in the request handler;
never logged, never written to disk, never sent in a response.

See README.md and homelab repo's ARCHITECTURE.md for the threat model.
"""

import http.server
import secrets
import string
import subprocess
import sys
import urllib.parse
import uuid

PORT = 8765
MAX_LEN = 256  # request length cap; defensive

# Whitelisted generators. Keys are the public `generator=...` values.
# Values are callables taking an int `n` and returning bytes.
GENERATORS = {
    "hex": lambda n: secrets.token_hex(n).encode(),
    "base64": lambda n: secrets.token_urlsafe(n).encode(),
    "uuid": lambda _n: str(uuid.uuid4()).encode(),
    # pwgen invocations use the pwgen binary for the alpha[-symbol]
    # character classes most services expect for passwords.
    "pwgen": lambda n: _pwgen(n, symbols=False),
    "pwgen-symbols": lambda n: _pwgen(n, symbols=True),
}


def _pwgen(n: int, *, symbols: bool) -> bytes:
    """Wrap pwgen(1) for non-hex passwords."""
    args = ["pwgen", "--secure"]
    if symbols:
        args.append("--symbols")
    args += [str(n), "1"]
    out = subprocess.run(args, check=True, capture_output=True).stdout
    return out.strip()


def encrypt(name: str, plaintext: bytes) -> bytes:
    """Pipe plaintext into systemd-creds; return ciphertext bytes.

    --with-key=host binds the result to /var/lib/systemd/credential.secret
    (read-only bind-mounted in by the Quadlet unit). --name=<name>
    pins the credential name; LoadCredentialEncrypted= on the consuming
    service must use the same name.
    """
    proc = subprocess.run(
        [
            "systemd-creds", "encrypt",
            "--with-key=host",
            f"--name={name}",
            "-", "-",
        ],
        input=plaintext,
        capture_output=True,
        check=True,
    )
    return proc.stdout


class Handler(http.server.BaseHTTPRequestHandler):

    # Silence default access logging; we don't want to risk capturing
    # request bodies or query strings that might leak metadata.
    def log_message(self, *_a, **_k):
        pass

    def _send(self, status: int, body: bytes, content_type: str = "text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            self._send(200, b"ok\n")
            return
        self._send(404, b"not found\n")

    def do_POST(self):
        if self.path != "/gen":
            self._send(404, b"not found\n")
            return

        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_LEN:
            self._send(400, b"bad request length\n")
            return

        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        form = urllib.parse.parse_qs(raw, strict_parsing=False)

        try:
            name = form["name"][0]
            generator = form["generator"][0]
        except (KeyError, IndexError):
            self._send(400, b"missing name or generator\n")
            return

        if not name or not all(c in _NAME_OK for c in name):
            self._send(400, b"invalid name\n")
            return

        if generator not in GENERATORS:
            self._send(400, b"unknown generator\n")
            return

        try:
            n = int(form.get("n", ["32"])[0])
        except ValueError:
            self._send(400, b"invalid n\n")
            return
        if not 1 <= n <= 1024:
            self._send(400, b"n out of range\n")
            return

        try:
            plaintext = GENERATORS[generator](n)
            ciphertext = encrypt(name, plaintext)
        except subprocess.CalledProcessError as e:
            # Don't echo stderr — it might quote plaintext on malformed
            # input. Log internally only.
            sys.stderr.write(f"encrypt failed: rc={e.returncode}\n")
            self._send(500, b"encrypt failed\n")
            return
        finally:
            # Best-effort: drop the local reference. Python doesn't
            # zero memory on GC but this at least shortens the window.
            plaintext = None  # noqa: F841

        self._send(200, ciphertext)


# Credential names: letters, digits, dash, underscore, dot.
_NAME_OK = set(string.ascii_letters + string.digits + "-_.")


def main():
    server = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    sys.stderr.write(f"gen-secret listening on :{PORT}\n")
    sys.stderr.flush()
    server.serve_forever()


if __name__ == "__main__":
    main()
