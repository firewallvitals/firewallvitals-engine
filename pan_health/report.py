"""Reports: Markdown for people, JSON for machines."""
import json
from .redaction import redact_text, redact

ICON = {'ok': '✅', 'warn': '⚠️', 'bad': '🚨', 'info': 'ℹ️', 'unknown': '❔'}
AREAS = [('system', 'System'), ('cloud', 'Cloud services and regions'), ('logging', 'Log forwarding'), ('content', 'Signatures and content updates'),
         ('licences', 'Licences'), ('policy', 'Policy for the firewall\'s own traffic'), ('best-practice', 'Best practice')]


def markdown(results, meta):
    head = (f"# PAN-OS health check - {meta.get('firewall') or 'firewall'}\n\n"
            f"{meta.get('model', '')} · serial {meta.get('serial', '')} · PAN-OS {meta.get('sw_version', '')} · firewall time {meta.get('firewall_time', '')} · "
            f"source {meta.get('source', '')} · package {meta.get('package_version', '')} · {meta.get('api_calls', 0)} read-only calls\n\n"
            f"**Overall: {ICON.get(meta.get('overall'), '')} {meta.get('overall', '').upper()}**\n")
    out = [head]
    known = {a for a, _ in AREAS}
    for area, title in AREAS + [(a, a) for a in sorted({r['area'] for r in results} - known)]:
        rows = [r for r in results if r['area'] == area]
        if not rows:
            continue
        out.append(f"\n## {title}\n\n| | Check | Result |\n|---|---|---|")
        out += [f"| {ICON.get(r['status'], '')} | {r['title']} | {r['summary'].replace('|', '/')} |" for r in rows]
    todo = [r for r in results if r['status'] in ('bad', 'warn') and r.get('fix')]
    if todo:
        out.append('\n## What to fix\n')
        out += [f"- {ICON[r['status']]} **{r['title']}** - {r['fix']}" for r in todo]
    return redact_text('\n'.join(out) + '\n')


def as_json(results, meta):
    return json.dumps(redact({'meta': meta, 'results': results}), indent=2, default=str)
