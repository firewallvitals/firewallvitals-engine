# Contributing to FirewallVitals Engine

Thank you for helping improve PAN-OS checks for the Palo Alto Networks community!

## Golden Rule: Zero Real Customer Data

**Never** include real firewall configs, TSFs, stats dumps, customer names, real hostnames, serial numbers, live public IP addresses, or credentials in issues, discussions, or pull requests.

- Use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and synthetic names (`SAMPLE-FW01`, `example-rule`).
- Strip or replace any identifying details before sharing an XML snippet.

## Local Setup & Running Tests

The engine has **zero external dependencies** (pure Python 3.10+ standard library):

```bash
git clone https://github.com/firewallvitals/firewallvitals-engine.git
cd firewallvitals-engine

# Run all 187 synthetic fixture tests
python3 tests/fixture_test.py

# Smoke-test the CLI on the public IronSkillet template
python3 -m pan_health --config-xml examples/ironskillet-panos-10.2.xml
```

## Ways to Contribute

1. **Report a PAN-OS 10 / 11 / 12 quirk or false positive:** Open an issue describing the PAN-OS version, the minimal anonymised XML/CLI snippet, what the engine reported, and what you expected.
2. **Propose or add a new check:**
   - Check logic lives in `pan_health/checks.py`, `pan_health/bestpractice.py`, `pan_health/deep.py`, or `pan_health/activity.py`.
   - Human explanation, rationale, control frameworks, and official Palo Alto documentation links live in `pan_health/advice.json`.
   - Every new or changed check **must** include at least one synthetic test case in `tests/fixture_test.py` proving both the firing case and the clean/silent case.
3. **Update PAN-OS EOL dates, platforms, or cloud endpoints:** Data tables live cleanly in `pan_health/versions.json`, `pan_health/platforms.json`, `pan_health/endpoints.json`, and `pan_health/licences.json`.

## Pull Request Checklist

- [ ] `python3 tests/fixture_test.py` passes 100%
- [ ] Pure Python standard library only (no third-party dependencies added)
- [ ] Zero real customer data, serials, live IPs, or secrets in code, tests, or commit messages
- [ ] Every finding cites factual evidence from the input (never guesses when data is absent)
- [ ] Vendor documentation links use official `https://docs.paloaltonetworks.com/...` URLs where applicable
