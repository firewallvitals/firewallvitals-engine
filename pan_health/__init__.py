"""PAN-OS health check - read-only checks of a Palo Alto Networks firewall: cloud service connections (per region), signature and
content updates, device certificate, licences, log forwarding and the firewall's own traffic that its policy blocks.

Standard library only. Two ways to run it:
  * standalone:  python3 -m pan_health --host <firewall> --key-file <file with a read-only API key> [--logs] [--md report.md]
  * embedded:    pan_health.run(Client(transport=...), config_xml=..., provided=..., own_denied=...) from a monitoring platform
                 that already owns API access (its own allowlist and call log) and can supply data it already holds.
Nothing is ever changed on the firewall: every request passes client.guard() before it is sent.
The browser bundle is file-only and ships without the live API client (PH-370), so Client is absent there.
"""
from .version import __version__   # noqa: F401
try:
    from .client import Client, ReadOnlyRefused   # noqa: F401
except ImportError:
    pass
from .engine import run, worst   # noqa: F401
