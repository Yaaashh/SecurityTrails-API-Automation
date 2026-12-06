# SecurityTrails-API-Automation

A Python script that interacts with the **SecurityTrails REST API** to automate domain intelligence, DNS history, and subdomain lookups.

## Features
- Queries SecurityTrails API endpoints for DNS records and associated subdomains.
- Parses raw JSON API responses into clean, structured outputs.
- Handles API authentication headers, status validation, and basic rate-limit errors.

## Prerequisites
- Python 3.x
- `requests` library (`pip install requests`)
- A valid [SecurityTrails API Key](https://securitytrails.com/)
