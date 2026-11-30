# Security Policy

## Reporting a Vulnerability

If you discover a security issue in `firewallvitals-engine` (for example: XML/archive parsing safety, redaction bypass, or a flaw in the read-only API guard in `pan_health/client.py`), please report it privately rather than opening a public GitHub issue:

- **Email:** info@firewallvitals.com (subject: `Security report: firewallvitals-engine`)

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.

## Privacy Reminder for Public Issues

**Do not attach real Palo Alto tech support files (TSFs), stats dumps, or production `running-config.xml` files to GitHub Issues or Pull Requests.** Always use minimal synthetic XML snippets with RFC 5737 documentation IP addresses (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
