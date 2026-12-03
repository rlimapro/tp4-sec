"""Generate a local CA and a TLS certificate for DEVELOPMENT and TESTS only.

The TP4 deliverable uses a Let's Encrypt certificate (see COMO-USAR.md). This
script reproduces the same *structure* offline — a CA, a leaf certificate with
the hostname in subjectAltName, ``fullchain.pem`` and ``privkey.pem`` — so the
tests and the automated demo can exercise real chain + hostname validation.

    python scripts/gen_dev_tls.py --out certs/dev-tls --name localhost
    # cliente: --cafile certs/dev-tls/dev-ca.crt
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


@dataclass(frozen=True)
class DevTLSFiles:
    ca_certificate: Path
    fullchain: Path
    private_key: Path


def _san(names: list[str]) -> x509.SubjectAlternativeName:
    entries: list[x509.GeneralName] = []
    for name in names:
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            entries.append(x509.DNSName(name))
    return x509.SubjectAlternativeName(entries)


def generate_dev_tls(out_dir: str | Path, names: list[str], days: int = 30) -> DevTLSFiles:
    """Write ``dev-ca.crt``, ``fullchain.pem`` and ``privkey.pem`` into ``out_dir``."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TP4 Dev CA (NÃO usar em produção)")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(_san(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )

    pem = serialization.Encoding.PEM
    files = DevTLSFiles(out / "dev-ca.crt", out / "fullchain.pem", out / "privkey.pem")
    files.ca_certificate.write_bytes(ca_cert.public_bytes(pem))
    # Same layout as Let's Encrypt: leaf first, then the issuer.
    files.fullchain.write_bytes(leaf_cert.public_bytes(pem) + ca_cert.public_bytes(pem))
    files.private_key.write_bytes(
        leaf_key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    files.private_key.chmod(0o600)
    return files


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default="certs/dev-tls")
    parser.add_argument("--name", action="append", help="hostname/IP (repita para vários)")
    args = parser.parse_args()
    files = generate_dev_tls(args.out, args.name or ["localhost", "127.0.0.1"])
    print(f"AC de desenvolvimento: {files.ca_certificate}")
    print(f"Certificado (cadeia):  {files.fullchain}")
    print(f"Chave privada TLS:     {files.private_key}")


if __name__ == "__main__":
    main()
