#!/usr/bin/env python3
"""
Генерация самоподписанного сертификата для TLS (тест или whitelist SNI).
Использование: python scripts/gen_ldt_cert.py [--out-dir DIR] [--host HOST]
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def main() -> None:
    p = argparse.ArgumentParser(description="Generate self-signed cert for LDT TLS")
    p.add_argument("--out-dir", default=".", help="Output directory for cert.pem and key.pem")
    p.add_argument("--host", default="localhost", help="Common Name / hostname for cert")
    p.add_argument("--days", type=int, default=365, help="Validity in days")
    args = p.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cert_file = out_dir / "cert.pem"
    key_file = out_dir / "key.pem"

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.host)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow())
        .not_valid_after(datetime.utcnow() + timedelta(days=args.days))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(args.host), x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    key_file.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"Written: {cert_file}, {key_file}")
    print(f"Run server: python server_ldt.py --transport tls --port 8443 --cert {cert_file} --key {key_file}")


if __name__ == "__main__":
    main()
