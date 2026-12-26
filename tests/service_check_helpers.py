"""A small fake TLS service for the --service-check tests.

FakeService listens on 127.0.0.1, optionally speaks a STARTTLS dialog
first, and presents the certificate it loaded last. Like a real service it
only (re)loads its certificate files on a "restart": restart_command()
returns a shell command (for --exec) that touches a marker file, and the
next connection reloads key/cert from the configured paths. Modes:
  "ok"     - reload normally
  "stale"  - ignore restarts, keep serving the old certificate
  "dead"   - after the next restart, close every connection at once
"""
import os
import socket
import ssl
import tempfile
import threading

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from csr_test_helpers import make_cert_for_key
from platform_test_helpers import touch_command


def make_key_and_cert(fqdns="svc.example.com", days=90):
    key = ec.generate_private_key(ec.SECP256R1())
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    return key_pem, make_cert_for_key(key, fqdns, days=days)


class FakeService:
    def __init__(self, key_path, cert_path, proto=None, mode="ok", loaded=None):
        self.key_path, self.cert_path, self.proto, self.mode = key_path, cert_path, proto, mode
        self.dead = False
        self.sni_seen = []
        self._tmp = tempfile.mkdtemp(prefix="fake-service-")
        self.marker = os.path.join(self._tmp, "restart")
        self.context = None
        if loaded:
            self._load(*loaded)
        elif os.path.exists(cert_path):
            self._load_files()
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self._stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def restart_command(self):
        return touch_command(self.marker)

    def _load(self, key_pem, cert_pem):
        key_file = os.path.join(self._tmp, "k.pem")
        cert_file = os.path.join(self._tmp, "c.pem")
        with open(key_file, "w") as f:
            f.write(key_pem)
        with open(cert_file, "w") as f:
            f.write(cert_pem)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_file, key_file)
        context.sni_callback = lambda sock, name, ctx: self.sni_seen.append(name)
        self.context = context

    def _load_files(self):
        with open(self.key_path) as f:
            key_pem = f.read()
        with open(self.cert_path) as f:
            cert_pem = f.read()
        self._load(key_pem, cert_pem)

    def _restart_if_requested(self):
        if not os.path.exists(self.marker):
            return
        os.remove(self.marker)
        if self.mode == "dead":
            self.dead = True
        elif self.mode == "ok":
            try:
                self._load_files()
            except Exception:
                self.context = None

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            try:
                self._handle(conn)
            except Exception:
                pass
            finally:
                conn.close()

    def _handle(self, conn):
        self._restart_if_requested()
        if self.dead or self.context is None:
            return
        conn.settimeout(5)
        if self.proto:
            reader = conn.makefile("rb")
            if self.proto == "smtp":
                conn.sendall(b"220 fake ESMTP\r\n")
                reader.readline()
                conn.sendall(b"250-fake\r\n250 STARTTLS\r\n")
                reader.readline()
                conn.sendall(b"220 go ahead\r\n")
            elif self.proto == "ftp":
                conn.sendall(b"220 fake FTP\r\n")
                reader.readline()
                conn.sendall(b"234 AUTH TLS ok\r\n")
            elif self.proto == "pop3":
                conn.sendall(b"+OK fake POP3\r\n")
                reader.readline()
                conn.sendall(b"+OK begin TLS\r\n")
            elif self.proto == "imap":
                conn.sendall(b"* OK fake IMAP\r\n")
                reader.readline()
                conn.sendall(b"a1 OK begin TLS\r\n")
            reader.close()
        with self.context.wrap_socket(conn, server_side=True) as tls:
            try:
                tls.recv(1)
            except OSError:
                pass

    def close(self):
        self._stop = True
        self.listener.close()
