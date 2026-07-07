## Check Point SMB stats fetcher

Small Python utility to fetch CPU and memory stats from a Check Point SMB appliance using the Web API.

## Overview

This script logs into a Check Point SMB appliance using the Web API and retrieves CPU and memory statistics via clish commands.

It is API-only and no longer uses SSH.

## Installation

Install dependencies from `requirements.txt`:

```bash
pip install -r requirements.txt
```

## Usage

```bash
python scripts/checkpoint_smb_stats.py <host> --api-user <user> --api-pass <pass>
```

Example:

```bash
python scripts/checkpoint_smb_stats.py 192.168.1.1 --api-user admin --api-pass xxxxxx --api-port 4434 --insecure
```

## Options

- `--api-user`: API username
- `--api-pass`: API password
- `--api-port`: API port for Web API (default: `4434`)
- `--insecure`: Ignore TLS certificate verification for self-signed certs
- `--debug`: Enable debug logging for API calls and payloads

## Behavior

- Logs into the appliance using the Web API `/web-api/login` endpoint
- Runs `run-clish-command` for:
  - `show system resources`
  - `cpstat os -f cpu`
  - `show memory-usage`
- Parses output into readable CPU and memory results
- Prints a human-readable summary and raw command output when available

## Notes

- The script decodes base64-encoded `run-clish-command` output automatically.
- The output is rendered as plain text rather than JSON.
- If the API command endpoint is unavailable, the script falls back to a legacy `show-hosts` call for compatibility.
