"""The certificate that signed the loader."""

import hashlib

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.hazmat.primitives.serialization import pkcs7

from .pe_file import PeFile


def read_certificate(file: PeFile, warnings: list) -> dict:
    """The signer's certificate. An unsigned file is a normal result."""
    directories = file.pe.OPTIONAL_HEADER.DATA_DIRECTORY
    offset, size = (directories[4].VirtualAddress, directories[4].Size) if len(directories) > 4 else (0, 0)
    if not size:
        return {"signed": False}
    table = file.data[offset : offset + size]
    if len(table) < size or size < 12:
        warnings.append(f"certificate: the signature at offset {offset} is past the {len(file.data)} bytes read")
        return {"signed": True}
    der_length = 4 + int.from_bytes(table[10:12], "big")  # after the 8-byte header: 30 82 and a 2-byte length
    try:
        certificates = pkcs7.load_der_pkcs7_certificates(table[8 : 8 + der_length])
        signers = [c for c in certificates if has_usage(c, x509.ExtendedKeyUsageOID.CODE_SIGNING)]
        leaves = [c for c in signers if not is_authority(c)]
        if len(leaves) == 1:
            return {"signed": True, **describe_certificate(leaves[0])}
        reason = f"{len(leaves)} code signing certificates, one expected"
    except (ValueError, UnsupportedAlgorithm) as error:
        reason = f"unreadable signature ({type(error).__name__})"
    warnings.append(f"certificate: {reason}")
    return {"signed": True}


def describe_certificate(certificate: x509.Certificate) -> dict:
    start, end = certificate.not_valid_before_utc, certificate.not_valid_after_utc
    description = {
        "subject": certificate.subject.rfc4514_string(),
        "serial": whole_bytes_hex(certificate.serial_number),
        "sha256": hashlib.sha256(certificate.public_bytes(Encoding.DER)).hexdigest(),
        "not_before": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "valid_days": (end - start).days,
        "issuer_is_subject": certificate.issuer == certificate.subject,
        "own_signature_verifies": own_signature_verifies(certificate),
    }
    try:
        identifier = certificate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        description["subject_key_identifier"] = identifier.digest.hex()
    except x509.ExtensionNotFound:
        pass
    return description


def has_usage(certificate: x509.Certificate, usage: x509.ObjectIdentifier) -> bool:
    try:
        return usage in certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return False


def is_authority(certificate: x509.Certificate) -> bool:
    try:
        return certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def own_signature_verifies(certificate: x509.Certificate) -> bool:
    """Whether the certificate is really signed by its own key, as a self-signed one must be."""
    try:
        certificate.verify_directly_issued_by(certificate)
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        return False
    return True


def whole_bytes_hex(number: int) -> str:
    """Hex of a serial number as the certificate stores it: two digits per byte, whatever its length."""
    digits = f"{number:x}"
    return digits.zfill(len(digits) + len(digits) % 2)
