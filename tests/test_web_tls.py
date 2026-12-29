import asyncio
import os
import ssl
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

import httpx2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from mcp.server.mcpserver.exceptions import ToolError

from deco_mcp import config
from deco_mcp.server import surface_errors
from deco_mcp.web import DecoWebClient


def write_self_signed(directory: str, name: str) -> tuple[str, str]:
    """Both certificates carry the same subject, as an impostor's would, and have expired, which a pin ignores."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tplinkdeco.net")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=2))
        .not_valid_after(now - timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = Path(directory, f"{name}.pem"), Path(directory, f"{name}.key")
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return str(cert_path), str(key_path)


class PinnedCertificateTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.cert, key = write_self_signed(directory.name, "deco")
        self.other_cert, _ = write_self_signed(directory.name, "other")
        self.requests: list[bytes] = []
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.cert, key)
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 0, ssl=tls)
        self.addAsyncCleanup(self.stop)
        self.host = f"https://127.0.0.1:{self.server.sockets[0].getsockname()[1]}"

    async def stop(self):
        self.server.close()
        await self.server.wait_closed()

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        data = await reader.read(65536)
        if data:
            self.requests.append(data)
            writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
        writer.close()

    async def request_with(self, cert_file: str) -> None:
        with mock.patch.dict(os.environ, {"DECO_HOST": self.host, "DECO_CERT_FILE": cert_file}):
            client = DecoWebClient(self.host, "unused", config.web_tls())
        try:
            await client._http.post("login")
        finally:
            await client.close()

    async def test_the_pinned_certificate_is_accepted(self):
        await self.request_with(self.cert)
        self.assertEqual(len(self.requests), 1)

    async def test_any_other_certificate_is_refused_before_anything_is_sent(self):
        with self.assertRaisesRegex(httpx2.ConnectError, "CERTIFICATE_VERIFY_FAILED"):
            await self.request_with(self.other_cert)
        self.assertEqual(self.requests, [])

    async def test_a_refused_certificate_is_explained_to_the_user(self):
        with self.assertRaisesRegex(ToolError, "not the one in DECO_CERT_FILE"):
            await surface_errors(self.request_with)(self.other_cert)


class WebTlsConfigTest(unittest.TestCase):
    def test_verification_stays_off_unless_a_certificate_is_configured(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("DECO_CERT_FILE", None)
            self.assertIs(config.web_tls(), False)

    def test_a_missing_file_is_an_error_rather_than_unverified(self):
        with mock.patch.dict(os.environ, {"DECO_CERT_FILE": "/nonexistent.pem"}), self.assertRaises(RuntimeError):
            config.web_tls()

    def test_plain_http_is_refused_when_a_certificate_is_pinned(self):
        env = {"DECO_CERT_FILE": "/any.pem", "DECO_HOST": "http://192.168.68.1"}
        with mock.patch.dict(os.environ, env), self.assertRaisesRegex(RuntimeError, "https"):
            config.web_tls()


if __name__ == "__main__":
    unittest.main()
