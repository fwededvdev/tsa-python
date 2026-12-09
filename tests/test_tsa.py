import hashlib
import http.client
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from asn1crypto import algos

from tsa_server.pki import cert_to_pem, create_ca, issue_tsa_cert, key_to_pem, write_pem
from tsa_server.server import make_handler
from tsa_server.tsa import (MessageImprint, TimeStampReq, TimeStampResp, TSTInfo,
                            TSAService)

SHA256 = "2.16.840.1.101.3.4.2.1"
MD5 = "1.2.840.113549.2.5"


def tst_info_of(resp):
    raw = resp["time_stamp_token"]["content"]["encap_content_info"]["content"].parsed
    return TSTInfo.load(raw.dump())


def make_query(data=b"hello tsa", hash_oid=SHA256, nonce=42):
    digest = hashlib.sha256(data).digest() if hash_oid == SHA256 else hashlib.md5(data).digest()
    values = {
        "version": 1,
        "message_imprint": MessageImprint({
            "hash_algorithm": algos.DigestAlgorithm({"algorithm": hash_oid}),
            "hashed_message": digest,
        }),
        "cert_req": True,
    }
    if nonce is not None:
        values["nonce"] = nonce
    return TimeStampReq(values).dump()


def openssl_available():
    return shutil.which("openssl") is not None


class TSAFixtureMixin:
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="tsa-test-"))
        ca_cert, ca_key = create_ca("Test Root CA")
        tsa_cert, tsa_key = issue_tsa_cert(ca_cert, ca_key, "tsa.test.local",
                                            dns_names=["tsa.test.local"])
        write_pem(cls.tmp / "ca.crt", cert_to_pem(ca_cert), mode=0o644)
        write_pem(cls.tmp / "ca.key", key_to_pem(ca_key))
        write_pem(cls.tmp / "tsa.crt", cert_to_pem(tsa_cert), mode=0o644)
        write_pem(cls.tmp / "tsa.key", key_to_pem(tsa_key))
        cls.ca_cert = ca_cert
        cls.service = TSAService(
            cert_path=cls.tmp / "tsa.crt",
            key_path=cls.tmp / "tsa.key",
            chain_path=cls.tmp / "ca.crt",
            serial_file=cls.tmp / "serial.txt",
            policy_oid="1.3.6.1.4.1.99999.1.1",
        )

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)


class TestTSACore(TSAFixtureMixin, unittest.TestCase):
    def test_granted_response_structure(self):
        resp_der = self.service.handle_request(make_query())
        resp = TimeStampResp.load(resp_der)
        self.assertEqual(resp["status"]["status"].native, 0)
        token = resp["time_stamp_token"]
        self.assertEqual(token["content_type"].native, "signed_data")

    def test_nonce_echoed(self):
        resp = TimeStampResp.load(self.service.handle_request(make_query(nonce=12345)))
        tst = tst_info_of(resp)
        self.assertEqual(tst["nonce"].native, 12345)
        self.assertEqual(tst["policy"].native, "1.3.6.1.4.1.99999.1.1")

    def test_serial_increments(self):
        first = TimeStampResp.load(self.service.handle_request(make_query(nonce=1)))
        second = TimeStampResp.load(self.service.handle_request(make_query(nonce=2)))
        self.assertEqual(tst_info_of(second)["serial_number"].native,
                         tst_info_of(first)["serial_number"].native + 1)

    def test_md5_rejected(self):
        resp = TimeStampResp.load(self.service.handle_request(make_query(hash_oid=MD5, nonce=None)))
        status = resp["status"]
        self.assertEqual(status["status"].native, 2)
        self.assertIn("badAlg", status["fail_info"].native)

    def test_garbage_rejected(self):
        from tsa_server.tsa import TSAError
        with self.assertRaises(TSAError):
            self.service.handle_request(b"\x30\x03\x02\x01\x05")

    @unittest.skipUnless(openssl_available(), "openssl CLI not available")
    def test_openssl_verify(self):
        query_der = make_query(b"interop data", nonce=777)
        resp_der = self.service.handle_request(query_der)
        q = self.tmp / "q.der"
        r = self.tmp / "r.der"
        q.write_bytes(query_der)
        r.write_bytes(resp_der)
        result = subprocess.run(
            ["openssl", "ts", "-verify", "-queryfile", str(q), "-in", str(r),
             "-CAfile", str(self.tmp / "ca.crt"), "-untrusted", str(self.tmp / "tsa.crt")],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        self.assertIn("Verification: OK", result.stdout + result.stderr)


class TestTSAHttp(TSAFixtureMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.service))
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        super().tearDownClass()

    def test_http_roundtrip_with_openssl_query(self):
        if not openssl_available():
            self.skipTest("openssl CLI not available")
        data = self.tmp / "data.bin"
        data.write_bytes(b"http interop payload")
        q = self.tmp / "http-q.der"
        subprocess.run(
            ["openssl", "ts", "-query", "-data", str(data), "-sha256",
             "-out", str(q)],
            check=True, capture_output=True)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("POST", "/", body=q.read_bytes(),
                     headers={"Content-Type": "application/timestamp-query"})
        response = conn.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Content-Type"), "application/timestamp-reply")
        reply = response.read()
        conn.close()
        r = self.tmp / "http-r.der"
        r.write_bytes(reply)
        result = subprocess.run(
            ["openssl", "ts", "-verify", "-queryfile", str(q), "-in", str(r),
             "-CAfile", str(self.tmp / "ca.crt"), "-untrusted", str(self.tmp / "tsa.crt")],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)

    def test_get_info(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", "/")
        response = conn.getresponse()
        self.assertEqual(response.status, 200)
        self.assertIn(b"RFC 3161", response.read())
        conn.close()

    def test_http_bad_request(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("POST", "/", body=b"not a timestamp query",
                     headers={"Content-Type": "application/timestamp-query"})
        response = conn.getresponse()
        self.assertEqual(response.status, 400)
        response.read()
        conn.close()


if __name__ == "__main__":
    unittest.main()
