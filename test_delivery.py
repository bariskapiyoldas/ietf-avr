"""Local TLS transport with synthetic signed manifests and inert bytes."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
import ssl, subprocess, tempfile, unittest, http.client, json
from pathlib import Path
from avr import require, verified, digest, sign, encode, Denied
import test_guarded


class Server(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        status, data, size = self.server.objects[self.path]
        self.send_response(status)
        self.send_header("Content-Length", str(size))
        if status == 302:
            self.send_header("Location", "/image")
        self.end_headers()
        self.wfile.write(data)


def read(port, context, url):
    c = http.client.HTTPSConnection("localhost", port, context=context, timeout=3)
    try:
        c.request("GET", url)
        res = c.getresponse()
        require(res.status == 200, "no redirects or missing files")
        require(res.length is not None and 0 < res.length <= 65536, "invalid length")
        return res.read()
    finally:
        c.close()


def stage(port, context, key, expected, folder, now=10):
    # Only a fixed synthetic lab catalogue is supported.
    body = json.loads(read(port, context, "/manifest"))
    m = body["record"]
    require(
        verified(key, m, bytes.fromhex(body["sig"])) and m == expected,
        "manifest rejected",
    )
    require(m["issued"] <= now < m["expires"], "expired")
    data = read(port, context, "/image")
    require(digest(data) == m["target"], "image mismatch")
    dest = folder / m["target"]
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as tmp:
        tmp.write(data)
    Path(tmp.name).replace(dest)
    return dest


class Transport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        key, cert = [str(Path(tmp.name) / n) for n in ("key", "cert")]
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key,
                "-out",
                cert,
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
                "-days",
                "1",
            ],
            check=True,
            capture_output=True,
        )
        s = ThreadingHTTPServer(("127.0.0.1", 0), Server)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        s.socket = ctx.wrap_socket(s.socket, server_side=True)
        cls.ctx = ssl.create_default_context(cafile=cert)
        cls.s = s
        Thread(target=s.serve_forever, daemon=True).start()
        cls.addClassCleanup(s.server_close)
        cls.addClassCleanup(s.shutdown)

    def setUp(self):
        self.l = test_guarded.Lab()
        self.l.setUp()
        self.addCleanup(self.l.doCleanups)
        self.f = self.l.f
        self.folder = Path(self.l.tmp.name) / "stage"
        self.folder.mkdir()
        self.s.objects = {}
        self.put(
            "/manifest",
            encode(dict(record=self.f.m, sig=sign(self.f.vendor, self.f.m).hex())),
        )
        self.put("/image", self.f.new)

    def put(self, path, data):
        self.s.objects[path] = (200, data, len(data))

    def stage(self, ctx=None, now=10):
        return stage(
            self.s.server_port,
            ctx or self.ctx,
            self.f.vendor.public_key(),
            self.f.m,
            self.folder,
            now,
        )

    def test_tls_to_peer_release(self):
        self.f.new = self.stage().read_bytes()
        self.l.start()
        self.l.blocked()
        self.assertEqual(self.l.finish(), "verified")
        self.f.reserve("R2", 18)

    def test_after_staging(self):
        path = self.stage()
        path.write_bytes(b"changed")
        self.f.new = path.read_bytes()
        with self.assertRaisesRegex(Denied, "digest"):
            self.f.reserve()

    def test_reject_untrusted_tls(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.stage(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))

    def test_expired(self):
        with self.assertRaisesRegex(Denied, "expired"):
            self.stage(now=50)

    def test_wrong_signature(self):
        self.put("/manifest", encode(dict(record=self.f.m, sig="00" * 64)))
        with self.assertRaisesRegex(Denied, "manifest"):
            self.stage()

    def test_interruption_and_retry(self):
        self.s.objects["/image"] = (200, b"abc", 100)
        with self.assertRaises(http.client.IncompleteRead):
            self.stage()
        self.assertFalse(list(self.folder.iterdir()))
        self.put("/image", self.f.new)
        self.assertEqual(self.stage().read_bytes(), self.f.new)


def failed(v):
    def test(self):
        self.s.objects["/image"] = v
        with self.assertRaises(Denied):
            self.stage()
        self.assertFalse(list(self.folder.iterdir()))

    return test


for k, v in dict(
    redirect=(302, b"", 0),
    missing=(404, b"", 0),
    oversize=(200, b"", 65537),
    empty=(200, b"", 0),
    corrupt=(200, b"abcd", 4),
).items():
    setattr(Transport, "test_" + k, failed(v))
