#!/usr/bin/env python3
"""Create a private CA and a TSA certificate signed by it.

Example:
    python3 scripts/make_tsa_cert.py --outdir ./pki --tsa-cn tsa.example.org
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from tsa_server.pki import (cert_to_pem, create_ca, issue_tsa_cert, key_to_pem,
                            write_pem)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--outdir", default="./pki", help="output directory")
    parser.add_argument("--ca-cn", default="Example TSA Root CA")
    parser.add_argument("--ca-org", default=None)
    parser.add_argument("--tsa-cn", default="tsa.example.org")
    parser.add_argument("--tsa-org", default=None)
    parser.add_argument("--tsa-dns", action="append", default=None,
                        help="subjectAltName DNS entry for the TSA cert (repeatable)")
    parser.add_argument("--key-type", choices=["rsa", "ec"], default="rsa")
    parser.add_argument("--ca-days", type=int, default=3650)
    parser.add_argument("--tsa-days", type=int, default=825)
    args = parser.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    ca_cert, ca_key = create_ca(args.ca_cn, args.ca_org, args.key_type, args.ca_days)
    tsa_cert, tsa_key = issue_tsa_cert(
        ca_cert, ca_key, args.tsa_cn, args.tsa_org, args.key_type,
        args.tsa_days, args.tsa_dns)

    write_pem(outdir / "ca.key", key_to_pem(ca_key))
    write_pem(outdir / "ca.crt", cert_to_pem(ca_cert), mode=0o644)
    write_pem(outdir / "tsa.key", key_to_pem(tsa_key))
    write_pem(outdir / "tsa.crt", cert_to_pem(tsa_cert), mode=0o644)
    write_pem(outdir / "tsa-chain.crt", cert_to_pem(tsa_cert) + cert_to_pem(ca_cert),
              mode=0o644)

    print(f"CA certificate : {outdir / 'ca.crt'}")
    print(f"CA private key : {outdir / 'ca.key'}  (keep secret)")
    print(f"TSA certificate: {outdir / 'tsa.crt'}")
    print(f"TSA private key: {outdir / 'tsa.key'}  (keep secret)")
    print(f"Chain file     : {outdir / 'tsa-chain.crt'}")
    print("\nStart the server with:")
    print(f"  tsa-server --cert {outdir}/tsa.crt --key {outdir}/tsa.key "
          f"--chain {outdir}/ca.crt")


if __name__ == "__main__":
    main()
