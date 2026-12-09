"""RFC 3161 Time-Stamp Authority core (freetsa.org compatible wire protocol)."""

import hashlib
import threading
from datetime import datetime, timezone
from pathlib import Path

from asn1crypto import algos, cms, core, x509
from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_SIGNING_CERTIFICATE_V2 = "1.2.840.113549.1.9.16.2.47"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"

DEFAULT_POLICY_OID = "1.3.6.1.4.1.99999.1.1"

PKI_STATUS_GRANTED = 0
PKI_STATUS_GRANTED_WITH_MODS = 1
PKI_STATUS_REJECTION = 2

HASH_ALGORITHMS = {
    "1.3.14.3.2.26": ("sha1", hashes.SHA1, "1.2.840.113549.1.1.5", "1.2.840.10045.4.1"),
    "2.16.840.1.101.3.4.2.4": ("sha224", hashes.SHA224, "1.2.840.113549.1.1.14", "1.2.840.10045.4.3.1"),
    "2.16.840.1.101.3.4.2.1": ("sha256", hashes.SHA256, "1.2.840.113549.1.1.11", "1.2.840.10045.4.3.2"),
    "2.16.840.1.101.3.4.2.2": ("sha384", hashes.SHA384, "1.2.840.113549.1.1.12", "1.2.840.10045.4.3.3"),
    "2.16.840.1.101.3.4.2.3": ("sha512", hashes.SHA512, "1.2.840.113549.1.1.13", "1.2.840.10045.4.3.4"),
}


class TSAError(Exception):
    """Raised when a request cannot be parsed at all (HTTP 400)."""


class MessageImprint(core.Sequence):
    _fields = [
        ("hash_algorithm", algos.DigestAlgorithm),
        ("hashed_message", core.OctetString),
    ]


class TimeStampReq(core.Sequence):
    _fields = [
        ("version", core.Integer),
        ("message_imprint", MessageImprint),
        ("req_policy", core.ObjectIdentifier, {"optional": True}),
        ("nonce", core.Integer, {"optional": True}),
        ("cert_req", core.Boolean, {"optional": True, "default": False}),
        ("extensions", cms.Extensions, {"optional": True, "implicit": 0}),
    ]


class Accuracy(core.Sequence):
    _fields = [
        ("seconds", core.Integer, {"optional": True}),
        ("millis", core.Integer, {"optional": True}),
        ("micros", core.Integer, {"optional": True}),
    ]


class TSTInfo(core.Sequence):
    _fields = [
        ("version", core.Integer),
        ("policy", core.ObjectIdentifier),
        ("message_imprint", MessageImprint),
        ("serial_number", core.Integer),
        ("gen_time", core.GeneralizedTime),
        ("accuracy", Accuracy, {"optional": True}),
        ("ordering", core.Boolean, {"default": False}),
        ("nonce", core.Integer, {"optional": True}),
        ("tsa", x509.GeneralName, {"optional": True, "explicit": 0}),
        ("extensions", cms.Extensions, {"optional": True, "explicit": 1}),
    ]


class ESSCertIDv2(core.Sequence):
    _fields = [
        ("hash_algorithm", algos.DigestAlgorithm, {"optional": True}),
        ("cert_hash", core.OctetString),
        ("issuer_serial", cms.IssuerAndSerialNumber, {"optional": True}),
    ]


class SigningCertificateV2(core.SequenceOf):
    _child_spec = ESSCertIDv2


class PKIFailureInfo(core.BitString):
    _map = {
        0: "badAlg",
        1: "badMessageCheck",
        2: "badRequest",
        3: "timeNotAvailable",
        4: "unacceptedPolicy",
        5: "unacceptedExtension",
        6: "addInfoNotAvailable",
        7: "systemFailure",
    }


class PKIFreeText(core.SequenceOf):
    _child_spec = core.UTF8String


class PKIStatusInfo(core.Sequence):
    _fields = [
        ("status", core.Integer),
        ("status_string", PKIFreeText, {"optional": True}),
        ("fail_info", PKIFailureInfo, {"optional": True}),
    ]


class TimeStampResp(core.Sequence):
    _fields = [
        ("status", PKIStatusInfo),
        ("time_stamp_token", cms.ContentInfo, {"optional": True}),
    ]


class TSAService:
    """Issues RFC 3161 time-stamp tokens signed with a CA-issued TSA certificate."""

    def __init__(self, cert_path, key_path, chain_path=None,
                 serial_file="tsa-serial.txt", policy_oid=DEFAULT_POLICY_OID):
        self.cert_path = Path(cert_path)
        self.key_path = Path(key_path)
        self.serial_file = Path(serial_file)
        self.policy_oid = policy_oid
        self._lock = threading.Lock()

        key_data = self.key_path.read_bytes()
        self._key = serialization.load_pem_private_key(key_data, password=None)
        if not isinstance(self._key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
            raise TSAError("unsupported key type: only RSA and EC keys are supported")

        self._cert = cx509.load_pem_x509_certificate(self.cert_path.read_bytes())
        self._cert_asn1 = x509.Certificate.load(
            self._cert.public_bytes(serialization.Encoding.DER))
        self._chain_asn1 = []
        if chain_path:
            chain_data = Path(chain_path).read_bytes()
            for pem_block in _split_pem_certificates(chain_data):
                block_cert = cx509.load_pem_x509_certificate(pem_block)
                if block_cert.fingerprint != self._cert.fingerprint:
                    self._chain_asn1.append(
                        x509.Certificate.load(
                            block_cert.public_bytes(serialization.Encoding.DER)))

    def next_serial(self):
        with self._lock:
            try:
                current = int(self.serial_file.read_text().strip())
            except (OSError, ValueError):
                current = 0
            current += 1
            self.serial_file.parent.mkdir(parents=True, exist_ok=True)
            self.serial_file.write_text(str(current))
            return current

    def handle_request(self, request_der):
        """Process a DER-encoded TimeStampReq and return a DER-encoded TimeStampResp."""
        try:
            req = TimeStampReq.load(request_der)
            if req["version"].native != 1:
                raise ValueError("unsupported version")
            hash_oid = req["message_imprint"]["hash_algorithm"]["algorithm"].dotted
            hashed_message = req["message_imprint"]["hashed_message"].native
        except Exception as exc:
            raise TSAError(f"cannot parse TimeStampReq: {exc}") from exc

        if hash_oid not in HASH_ALGORITHMS:
            return self._rejection("unsupported hash algorithm", {"badAlg"})

        _, hash_cls, _, _ = HASH_ALGORITHMS[hash_oid]
        nonce = req["nonce"].native
        token = self._build_token(hash_oid, hash_cls, hashed_message, nonce)
        resp = TimeStampResp({
            "status": PKIStatusInfo({"status": PKI_STATUS_GRANTED}),
            "time_stamp_token": token,
        })
        return resp.dump()

    def _rejection(self, message, fail_info):
        resp = TimeStampResp({
            "status": PKIStatusInfo({
                "status": PKI_STATUS_REJECTION,
                "status_string": [message],
                "fail_info": PKIFailureInfo(fail_info),
            }),
        })
        return resp.dump()

    def _build_token(self, hash_oid, hash_cls, hashed_message, nonce):
        now = datetime.now(timezone.utc)
        serial = self.next_serial()

        tst_info = TSTInfo({
            "version": 1,
            "policy": self.policy_oid,
            "message_imprint": MessageImprint({
                "hash_algorithm": algos.DigestAlgorithm({"algorithm": hash_oid}),
                "hashed_message": hashed_message,
            }),
            "serial_number": serial,
            "gen_time": now,
            "ordering": False,
            "nonce": nonce,
        })
        tst_der = tst_info.dump()
        message_digest = hashlib.new(
            HASH_ALGORITHMS[hash_oid][0], tst_der).digest()

        cert_der = self._cert.public_bytes(serialization.Encoding.DER)
        cert_id = ESSCertIDv2({
            "cert_hash": hashlib.sha256(cert_der).digest(),
        })
        signed_attrs = cms.CMSAttributes([
            cms.CMSAttribute({"type": OID_CONTENT_TYPE, "values": [OID_TST_INFO]}),
            cms.CMSAttribute({"type": OID_MESSAGE_DIGEST,
                              "values": [core.OctetString(message_digest)]}),
            cms.CMSAttribute({"type": OID_SIGNING_TIME,
                              "values": [cms.Time("utc_time", now)]}),
            cms.CMSAttribute({
                "type": OID_SIGNING_CERTIFICATE_V2,
                "values": [core.Sequence.load(_seq_wrap(SigningCertificateV2([cert_id]).dump()))],
            }),
        ])
        attrs_for_signature = b"\x31" + signed_attrs.dump()[1:]
        signature = self._sign(attrs_for_signature, hash_cls, hash_oid)
        signature_alg_oid = self._signature_algorithm_oid(hash_oid)

        certificates = [self._cert_asn1] + self._chain_asn1
        signed_data = cms.SignedData({
            "version": "v3",
            "digest_algorithms": [algos.DigestAlgorithm({"algorithm": hash_oid})],
            "encap_content_info": cms.EncapsulatedContentInfo({
                "content_type": OID_TST_INFO,
                "content": core.ParsableOctetString(tst_der),
            }),
            "certificates": cms.CertificateSet(certificates),
            "signer_infos": [cms.SignerInfo({
                "version": "v1",
                "sid": cms.IssuerAndSerialNumber({
                    "issuer": self._cert_asn1.issuer,
                    "serial_number": self._cert_asn1.serial_number,
                }),
                "digest_algorithm": algos.DigestAlgorithm({"algorithm": hash_oid}),
                "signed_attrs": signed_attrs,
                "signature_algorithm": algos.SignedDigestAlgorithm(
                    {"algorithm": signature_alg_oid}),
                "signature": signature,
            })],
        })
        return cms.ContentInfo({
            "content_type": OID_SIGNED_DATA,
            "content": signed_data,
        })

    def _signature_algorithm_oid(self, hash_oid):
        _, _, rsa_oid, ec_oid = HASH_ALGORITHMS[hash_oid]
        if isinstance(self._key, rsa.RSAPrivateKey):
            return rsa_oid
        return ec_oid

    def _sign(self, data, hash_cls, hash_oid):
        if isinstance(self._key, rsa.RSAPrivateKey):
            return self._key.sign(data, padding.PKCS1v15(), hash_cls())
        return self._key.sign(data, ec.ECDSA(hash_cls()))


def _der_length(n):
    if n < 128:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _seq_wrap(inner):
    return b"\x30" + _der_length(len(inner)) + inner


def _split_pem_certificates(data):
    blocks = []
    current = []
    for line in data.decode("ascii", errors="replace").splitlines():
        current.append(line)
        if line.strip() == "-----END CERTIFICATE-----":
            blocks.append(("\n".join(current) + "\n").encode("ascii"))
            current = []
    if not blocks:
        raise TSAError("no PEM certificates found in chain file")
    return blocks
