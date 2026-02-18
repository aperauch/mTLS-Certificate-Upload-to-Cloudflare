#!/usr/bin/env python3
"""
Upload a CA certificate to Cloudflare for mTLS (Mutual TLS).

Uses the Cloudflare API endpoint:
  POST /accounts/{account_id}/mtls_certificates

Reference:
  https://developers.cloudflare.com/api/resources/mtls_certificates/methods/create/
  https://developers.cloudflare.com/ssl/client-certificates/byo-ca/

Requirements:
  - The certificate MUST have Basic Constraints CA:TRUE
  - Allowed signature algorithms: SHA{1,256,384,512}WithRSA, ECDSAWithSHA{1,256,384,512}
  - Enterprise account required for BYOCA via SSL/TLS
  - Up to 5 CAs per Enterprise account (quota does not apply to Access-uploaded CAs)

Environment variables (set in .env or export):
  CLOUDFLARE_API_TOKEN  - API token with mTLS certificate edit permissions
  CLOUDFLARE_ACCOUNT_ID - Your Cloudflare account ID
"""

import argparse
import json
import logging
import sys
from pathlib import Path

import requests
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger(__name__)

CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4"

ALLOWED_SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.5",   # SHA1WithRSA
    "1.2.840.113549.1.1.11",  # SHA256WithRSA
    "1.2.840.113549.1.1.12",  # SHA384WithRSA
    "1.2.840.113549.1.1.13",  # SHA512WithRSA
    "1.2.840.10045.4.1",      # ECDSAWithSHA1
    "1.2.840.10045.4.3.2",    # ECDSAWithSHA256
    "1.2.840.10045.4.3.3",    # ECDSAWithSHA384
    "1.2.840.10045.4.3.4",    # ECDSAWithSHA512
}


def load_env_file(env_path: Path) -> dict[str, str]:
    """Load key=value pairs from a .env file, ignoring comments and blanks."""
    env_vars: dict[str, str] = {}
    if not env_path.is_file():
        return env_vars
    with env_path.open() as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, _, value = line.partition("=")
                env_vars[key.strip()] = value.strip().strip("\"'")
    return env_vars


def get_config(env_path: Path | None = None) -> tuple[str, str]:
    """Resolve API token and account ID from .env file or environment."""
    import os

    if env_path:
        env_vars = load_env_file(env_path)
        for k, v in env_vars.items():
            os.environ.setdefault(k, v)

    api_token = os.environ.get("CLOUDFLARE_API_TOKEN", "")
    account_id = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")

    if not api_token:
        logger.error("CLOUDFLARE_API_TOKEN is not set.")
        sys.exit(1)
    if not account_id:
        logger.error("CLOUDFLARE_ACCOUNT_ID is not set.")
        sys.exit(1)

    return api_token, account_id


def validate_ca_certificate(cert_pem: str) -> x509.Certificate:
    """
    Parse and validate that the PEM content is a CA certificate suitable
    for Cloudflare mTLS upload.

    Checks:
      1. Valid PEM-encoded X.509 certificate
      2. Basic Constraints extension present with CA=TRUE
      3. Signature algorithm is in the Cloudflare-allowed list
    """
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
    except Exception as exc:
        logger.error("Failed to parse PEM certificate: %s", exc)
        sys.exit(1)

    # Check Basic Constraints CA:TRUE
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        if not bc.value.ca:
            logger.error(
                "Certificate Basic Constraints CA is FALSE. "
                "Cloudflare requires CA:TRUE for mTLS CA uploads. "
                "This is a client/leaf certificate, not a CA certificate."
            )
            sys.exit(1)
    except x509.ExtensionNotFound:
        logger.error(
            "Certificate does not have a Basic Constraints extension. "
            "Cloudflare requires CA:TRUE."
        )
        sys.exit(1)

    # Check signature algorithm
    sig_oid = cert.signature_algorithm_oid.dotted_string
    if sig_oid not in ALLOWED_SIGNATURE_OIDS:
        logger.warning(
            "Signature algorithm OID %s may not be supported by Cloudflare. "
            "Allowed: SHA{1,256,384,512}WithRSA, ECDSAWithSHA{1,256,384,512}.",
            sig_oid,
        )

    logger.info("Certificate subject : %s", cert.subject.rfc4514_string())
    logger.info("Certificate issuer  : %s", cert.issuer.rfc4514_string())
    logger.info("Not before          : %s", cert.not_valid_before_utc)
    logger.info("Not after           : %s", cert.not_valid_after_utc)
    logger.info("CA                  : TRUE")
    logger.info("Signature algorithm : %s (OID %s)", cert.signature_algorithm_oid._name, sig_oid)

    return cert


def read_pem_file(file_path: Path) -> str:
    """
    Read a PEM file and return its content as a clean string.

    This avoids the common pitfall of manually replacing newlines with
    literal '\\n' characters -- instead we let Python's json module handle
    the escaping when serializing the request body.
    """
    raw = file_path.read_text(encoding="utf-8")

    # Normalize line endings (CRLF -> LF) and strip trailing whitespace
    cleaned = raw.replace("\r\n", "\n").strip() + "\n"
    return cleaned


def upload_mtls_certificate(
    api_token: str,
    account_id: str,
    cert_pem: str,
    name: str,
    private_key: str | None = None,
) -> dict:
    """
    Upload a CA certificate to Cloudflare mTLS certificates.

    POST /accounts/{account_id}/mtls_certificates
    Body:
      {
        "ca": true,
        "certificates": "<PEM string>",
        "name": "<friendly name>",
        "private_key": "<optional PEM key>"   # only needed for ZT block page
      }
    """
    url = f"{CLOUDFLARE_API_BASE}/accounts/{account_id}/mtls_certificates"

    headers = {
        "Authorization": f"Bearer {api_token}",
        "Content-Type": "application/json",
    }

    payload: dict = {
        "ca": True,
        "certificates": cert_pem,
        "name": name,
    }
    if private_key:
        payload["private_key"] = private_key

    # Log the request (redact token, show payload structure)
    logger.info("POST %s", url)
    logger.debug("Payload keys: %s", list(payload.keys()))

    response = requests.post(url, headers=headers, json=payload, timeout=30)

    try:
        result = response.json()
    except ValueError:
        logger.error("Non-JSON response (%s): %s", response.status_code, response.text[:500])
        sys.exit(1)

    if not result.get("success", False):
        errors = result.get("errors", [])
        logger.error("Cloudflare API returned errors:")
        for err in errors:
            logger.error("  [%s] %s", err.get("code", "?"), err.get("message", "unknown"))
        sys.exit(1)

    return result


def list_mtls_certificates(api_token: str, account_id: str) -> list[dict]:
    """
    List existing mTLS certificates on the account.

    GET /accounts/{account_id}/mtls_certificates
    """
    url = f"{CLOUDFLARE_API_BASE}/accounts/{account_id}/mtls_certificates"
    headers = {"Authorization": f"Bearer {api_token}"}

    response = requests.get(url, headers=headers, timeout=30)
    result = response.json()

    if not result.get("success", False):
        errors = result.get("errors", [])
        logger.error("Failed to list mTLS certificates:")
        for err in errors:
            logger.error("  [%s] %s", err.get("code", "?"), err.get("message", "unknown"))
        sys.exit(1)

    return result.get("result", [])


def get_mtls_certificate(api_token: str, account_id: str, cert_id: str) -> dict:
    """
    Get details for a specific mTLS certificate.

    GET /accounts/{account_id}/mtls_certificates/{certificate_id}
    """
    url = f"{CLOUDFLARE_API_BASE}/accounts/{account_id}/mtls_certificates/{cert_id}"
    headers = {"Authorization": f"Bearer {api_token}"}

    response = requests.get(url, headers=headers, timeout=30)
    result = response.json()

    if not result.get("success", False):
        errors = result.get("errors", [])
        logger.error("Failed to get mTLS certificate %s:", cert_id)
        for err in errors:
            logger.error("  [%s] %s", err.get("code", "?"), err.get("message", "unknown"))
        sys.exit(1)

    return result.get("result", {})


def cmd_upload(args: argparse.Namespace) -> None:
    """Handle the 'upload' subcommand."""
    api_token, account_id = get_config(args.env_file)

    cert_path = Path(args.cert_file)
    if not cert_path.is_file():
        logger.error("Certificate file not found: %s", cert_path)
        sys.exit(1)

    cert_pem = read_pem_file(cert_path)
    validate_ca_certificate(cert_pem)

    private_key_pem = None
    if args.key_file:
        key_path = Path(args.key_file)
        if not key_path.is_file():
            logger.error("Private key file not found: %s", key_path)
            sys.exit(1)
        private_key_pem = read_pem_file(key_path)

    name = args.name or cert_path.stem
    logger.info("Uploading CA certificate '%s' from %s ...", name, cert_path)

    result = upload_mtls_certificate(api_token, account_id, cert_pem, name, private_key_pem)

    cert_info = result.get("result", {})
    logger.info("Upload successful.")
    logger.info("  Certificate ID : %s", cert_info.get("id", "N/A"))
    logger.info("  Name           : %s", cert_info.get("name", "N/A"))
    logger.info("  CA             : %s", cert_info.get("ca", "N/A"))
    logger.info("  Issuer         : %s", cert_info.get("issuer", "N/A"))
    logger.info("  Uploaded at    : %s", cert_info.get("uploaded_on", "N/A"))
    logger.info("  Expires on     : %s", cert_info.get("expires_on", "N/A"))


def cmd_list(args: argparse.Namespace) -> None:
    """Handle the 'list' subcommand."""
    api_token, account_id = get_config(args.env_file)
    certs = list_mtls_certificates(api_token, account_id)

    if not certs:
        logger.info("No mTLS certificates found on this account.")
        return

    logger.info("Found %d mTLS certificate(s):", len(certs))
    for cert in certs:
        logger.info(
            "  [%s] name=%s  ca=%s  issuer=%s  expires=%s",
            cert.get("id", "?"),
            cert.get("name", "?"),
            cert.get("ca", "?"),
            cert.get("issuer", "?"),
            cert.get("expires_on", "?"),
        )


def cmd_get(args: argparse.Namespace) -> None:
    """Handle the 'get' subcommand."""
    api_token, account_id = get_config(args.env_file)
    cert = get_mtls_certificate(api_token, account_id, args.cert_id)

    print(json.dumps(cert, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Cloudflare mTLS CA Certificate Manager",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Examples:

  # Upload a public CA root certificate
  python upload_mtls_ca.py upload --cert-file /path/to/ca_root.pem --name "Vendor X Root CA"

  # Upload with a private key (needed only for Zero Trust block page)
  python upload_mtls_ca.py upload --cert-file ca.pem --key-file ca.key --name "My CA"

  # List all mTLS certificates on the account
  python upload_mtls_ca.py list

  # Get details for a specific certificate
  python upload_mtls_ca.py get --cert-id <certificate-uuid>

  # Use a custom .env file
  python upload_mtls_ca.py --env-file /path/to/.env upload --cert-file ca.pem
""",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=Path(__file__).parent / ".env",
        help="Path to .env file (default: .env in script directory)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable debug logging",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # upload subcommand
    upload_parser = subparsers.add_parser("upload", help="Upload a CA certificate for mTLS")
    upload_parser.add_argument(
        "--cert-file",
        required=True,
        help="Path to the PEM-encoded CA certificate file",
    )
    upload_parser.add_argument(
        "--key-file",
        default=None,
        help="Path to the PEM-encoded private key (optional, only for ZT block page)",
    )
    upload_parser.add_argument(
        "--name",
        default=None,
        help="Friendly name for the certificate (default: filename stem)",
    )

    # list subcommand
    subparsers.add_parser("list", help="List all mTLS certificates on the account")

    # get subcommand
    get_parser = subparsers.add_parser("get", help="Get details for an mTLS certificate")
    get_parser.add_argument(
        "--cert-id",
        required=True,
        help="The UUID of the mTLS certificate",
    )

    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    if args.command == "upload":
        cmd_upload(args)
    elif args.command == "list":
        cmd_list(args)
    elif args.command == "get":
        cmd_get(args)


if __name__ == "__main__":
    main()
