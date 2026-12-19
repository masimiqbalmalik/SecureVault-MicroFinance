"""Start SecureVault over HTTPS.

    python run.py                      # https://localhost:8443 (this PC only)
    python run.py --host 0.0.0.0       # lab server: reachable from the two workstations

TLS policy: TLS 1.2 minimum, forward-secret ECDHE key exchange with AES-GCM or
ChaCha20-Poly1305 only (no RSA key exchange, no CBC, no RC4/3DES).
The Flask development server is fine for a 3-machine lab; in production this
would sit behind a hardened reverse proxy (nginx/IIS) with the same TLS policy.
"""
import argparse
import ssl

from app import create_app
from app.config import HTTPS_PORT, KEYS_DIR


def tls_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    ctx.options |= ssl.OP_NO_COMPRESSION            # CRIME
    ctx.load_cert_chain(KEYS_DIR / "tls" / "server.crt", KEYS_DIR / "tls" / "server.key")
    return ctx


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=HTTPS_PORT)
    a = ap.parse_args()
    create_app().run(host=a.host, port=a.port, ssl_context=tls_context(), threaded=True, debug=False)
