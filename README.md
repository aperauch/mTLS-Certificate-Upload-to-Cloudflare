# Cloudflare mTLS CA Certificate Manager

CLI tool to upload, list, and inspect CA certificates for Mutual TLS (mTLS) on Cloudflare using the [mTLS Certificates API](https://developers.cloudflare.com/api/resources/mtls_certificates/methods/create/).

## Prerequisites

- Python 3.9+
- Cloudflare Enterprise account (required for [Bring Your Own CA](https://developers.cloudflare.com/ssl/client-certificates/byo-ca/))
- API token with **mTLS Certificates: Edit** permission ([create token](https://dash.cloudflare.com/profile/api-tokens))

### CA Certificate Requirements

Cloudflare validates uploaded certificates against these rules:

- **Basic Constraints** `CA` must be set to `TRUE` (leaf/client certs are rejected)
- Signature algorithm must be one of:
  - `SHA1WithRSA`, `SHA256WithRSA`, `SHA384WithRSA`, `SHA512WithRSA`
  - `ECDSAWithSHA1`, `ECDSAWithSHA256`, `ECDSAWithSHA384`, `ECDSAWithSHA512`
- Up to 5 CAs per Enterprise account (quota does not apply to CAs uploaded through Cloudflare Access)

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Copy the environment template and fill in your credentials:

```bash
cp .env.example .env
```

Edit `.env`:

```
CLOUDFLARE_API_TOKEN=<your-api-token>
CLOUDFLARE_ACCOUNT_ID=<your-account-id>
```

## Usage

### Upload a CA certificate

```bash
python upload_mtls_ca.py upload --cert-file /path/to/ca_root.pem --name "Vendor Root CA"
```

The script validates the certificate locally before uploading:
- Verifies `CA:TRUE` in Basic Constraints
- Checks the signature algorithm against Cloudflare's allowed list
- Logs subject, issuer, validity period, and algorithm details

Optional: include a private key (only required for [Zero Trust block page](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/user-side-certificates/custom-certificate/)):

```bash
python upload_mtls_ca.py upload --cert-file ca.pem --key-file ca.key --name "My CA"
```

### List all mTLS certificates

```bash
python upload_mtls_ca.py list
```

### Get details for a specific certificate

```bash
python upload_mtls_ca.py get --cert-id <certificate-uuid>
```

### Additional options

```bash
# Use a custom .env file
python upload_mtls_ca.py --env-file /path/to/.env upload --cert-file ca.pem

# Enable debug logging
python upload_mtls_ca.py -v upload --cert-file ca.pem --name "Debug Test"
```

## Project Structure

```
mtls/
  upload_mtls_ca.py   # Main CLI script
  requirements.txt    # Python dependencies
  .env.example        # Credential template
  .env                # Credentials (gitignored)
  .gitignore
  README.md
```

## Common Errors

| Error | Cause | Fix |
|---|---|---|
| `Certificate Basic Constraints CA is FALSE` | Uploading a client/leaf certificate instead of a CA certificate | Use the root CA (or intermediate CA) PEM file, not a client cert |
| `Certificate chain must include root CA` (dashboard) | Same as above -- the cert is not a CA | Upload the root CA that issued your client certificates |
| `Could not route to /client/v4/accounts/...` | Invalid or missing account ID | Verify `CLOUDFLARE_ACCOUNT_ID` in `.env` |
| `Authentication error` | Invalid or insufficient API token | Verify token has **mTLS Certificates: Edit** scope |

## API Reference

- [Upload mTLS certificate](https://developers.cloudflare.com/api/resources/mtls_certificates/methods/create/) -- `POST /accounts/{account_id}/mtls_certificates`
- [List mTLS certificates](https://developers.cloudflare.com/api/resources/mtls_certificates/methods/list/) -- `GET /accounts/{account_id}/mtls_certificates`
- [Get mTLS certificate](https://developers.cloudflare.com/api/resources/mtls_certificates/methods/get/) -- `GET /accounts/{account_id}/mtls_certificates/{certificate_id}`
- [Bring your own CA for mTLS](https://developers.cloudflare.com/ssl/client-certificates/byo-ca/)
- [mTLS in Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/mutual-tls-authentication/)
