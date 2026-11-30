"""Offline (no access to the firewall):  python3 -m pan_health --config-xml running-config.xml [--md report.md] [--json report.json]
Live, where read-only API access exists:  python3 -m pan_health --host 192.0.2.1 --key-file ~/.panos_ro_key [--insecure] [--logs]

Offline runs the checks the input holds and marks the rest 'not available in this source'. Live: the key file holds an API key of a
READ-ONLY admin (for example role 'Superuser (read-only)'); it is read at each call and never printed.
Exit code: 0 all fine, 1 something to look at, 2 a problem, 3 the check could not run."""
import argparse
import collections
import datetime as dt
import ipaddress
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from . import report
from .client import Client
from .engine import ConfigSource, run


def own_denied_from_logs(client, nlogs=5000):
    def query(ips, since):
        q = '(' + ' or '.join(f'(addr.src in {ip})' for ip in list(ips) + ['127.168.0.0/16']) + f") and (action neq allow) and (receive_time geq '{since:%Y/%m/%d %H:%M:%S}')"
        groups = collections.OrderedDict()
        for e in client.logs('traffic', q, nlogs=nlogs):
            k = (e.get('dst', ''), int(e.get('dport') or 0), e.get('app', ''), e.get('rule', ''), e.get('action', ''))
            g = groups.setdefault(k, dict(dst=k[0], port=k[1], app=k[2], rule=k[3], action=k[4], sessions=0, first='', last=''))
            g['sessions'] += 1
            t = e.get('receive_time', '')
            g['first'] = min(g['first'] or t, t)
            g['last'] = max(g['last'], t)
        return sorted(groups.values(), key=lambda g: -g['sessions'])
    return query


def _global(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return True


def cloud_volume(entries, basis):
    """Traffic-log sessions of App-ID paloalto-logging-service -> {'days', 'bytes', 'sessions', 'per_day', 'basis'} (days = calendar days seen)."""
    per = {}
    for e in entries:
        d = (e.get('receive_time') or e.get('time_generated') or '')[:10]
        if d:
            x = per.setdefault(d, [0, 0])
            x[0] += 1
            try:
                x[1] += int(e.get('bytes_sent') or 0)
            except ValueError:
                pass
    return {'days': len(per), 'sessions': sum(v[0] for v in per.values()), 'bytes': sum(v[1] for v in per.values()),
            'per_day': {d: {'sessions': v[0], 'bytes': v[1]} for d, v in sorted(per.items())}, 'basis': basis}


def logs_provided(client, nlogs=5000):
    """Live mode with --logs (1.7.2): what the best-practice advice needs from the logs, read-only log queries only -
    url_usage: encrypted-dns (DNS over HTTPS / TLS) hits and devices per rule from the URL log (measure before blocking);
    auth_events: administrator logins from the system log (logins per permitted management entry).
    A query that fails leaves that input out (the advice then says the usage is unknown)."""
    out = {}
    try:
        es = client.logs('url', '( category eq encrypted-dns )', nlogs=nlogs)
        per = {}
        for e in es:
            r = per.setdefault(e.get('rule', ''), {'hits': 0, 'devices': set()})
            r['hits'] += 1
            r['devices'].add(e.get('src', ''))
        ts = sorted(e.get('receive_time', '') for e in es if e.get('receive_time'))
        out['url_usage'] = {'period': (f"URL log {ts[0][:10]} - {ts[-1][:10]}" if ts else 'URL log') + (f", newest {nlogs:,} entries" if len(es) >= nlogs else ''),
                            'categories': {'encrypted-dns': {k: {'hits': v['hits'], 'devices': len(v['devices'])} for k, v in per.items()}}}
    except Exception:   # noqa: BLE001 - optional input
        pass
    try:   # new denies (1.7.3): denies of the last 24 h, then for the busiest internal (source, App-ID) pairs: denied before? allowed elsewhere?
        from . import parse
        from .engine import SHOW
        now = parse.fw_now(parse.system_info(client.op(SHOW['system'][0], 'system')))
        f = lambda t: t.strftime('%Y/%m/%d %H:%M:%S')
        day, week = now - dt.timedelta(hours=24), now - dt.timedelta(days=7)
        per = {}
        for e in client.logs('traffic', f"( action neq allow ) and ( receive_time geq '{f(day)}' )", nlogs=nlogs):
            k = (e.get('src', ''), e.get('app', ''), e.get('rule', ''))
            g = per.setdefault(k, {'src': k[0], 'app': k[1], 'rule': k[2], 'first': e.get('receive_time', ''), 'last': '', 'count': 0})
            g['count'] += 1
            g['first'] = min(g['first'] or e.get('receive_time', ''), e.get('receive_time', ''))
            g['last'] = max(g['last'], e.get('receive_time', ''))
        cand = sorted((g for g in per.values() if g['app'] not in ('incomplete', 'insufficient-data', 'not-applicable', 'icmp', 'ping')
                       and not _global(g['src'])), key=lambda g: -g['count'])[:8]
        allowed = []
        for g in cand:
            g['before'] = len(client.logs('traffic', f"( addr.src in {g['src']} ) and ( app eq {g['app']} ) and ( action neq allow ) and "
                                                     f"( receive_time geq '{f(week)}' ) and ( receive_time leq '{f(day)}' )", nlogs=1))
        for app in sorted({g['app'] for g in cand if not g['before']}):
            rules = collections.Counter(e.get('rule', '') for e in client.logs('traffic', f"( app eq {app} ) and ( action eq allow ) and "
                                                                                          f"( receive_time geq '{f(week)}' )", nlogs=200))
            allowed += [{'app': app, 'rule': r, 'count': n} for r, n in rules.items()]
        out['traffic_summary'] = {'from': f(week), 'until': f(now), 'denies': cand, 'allowed': allowed,
                                  'basis': f"traffic log (read-only log queries: newest {nlogs:,} denies of 24 h, earlier denies and allows of 7 days)"}
    except Exception:   # noqa: BLE001
        pass
    try:   # cloud log volume (1.8.1): what the firewall sends to the Strata Logging Service (App-ID paloalto-logging-service), 7 days
        from . import parse
        from .engine import SHOW
        now = parse.fw_now(parse.system_info(client.op(SHOW['system'][0], 'system')))
        since = (now - dt.timedelta(days=7)).strftime('%Y/%m/%d %H:%M:%S')
        es = client.logs('traffic', f"( app eq paloalto-logging-service ) and ( receive_time geq '{since}' )", nlogs=nlogs)
        out['cloud_log_volume'] = cloud_volume(es, f"traffic log on the firewall (read-only log query, 7 days{', newest ' + format(nlogs, ',') + ' sessions' if len(es) >= nlogs else ''})")
    except Exception:   # noqa: BLE001
        pass
    try:   # inbound use (1.9.0): what each allow rule that publishes an admin / data service really carried (read-only log queries, max 12 rules)
        from . import bestpractice
        root = client.export_config()
        rules = sorted({r['rule'] for p in bestpractice.published(root) for r in p['rules'] if r['risky'] or r['breadth'] == 3})[:12]
        per = {}
        for rule in rules:
            es = client.logs('traffic', f"( rule eq '{rule}' )", nlogs=2000)
            cc = collections.Counter(e.get('srcloc', '') for e in es if e.get('srcloc'))
            per[rule] = {'sessions': len(es), 'sources': len({e.get('src') for e in es}), 'countries': dict(cc.most_common(6)),
                         'completed': sum(1 for e in es if e.get('app') not in ('incomplete', 'insufficient-data', 'not-applicable'))}
        if rules:
            out['inbound_usage'] = {'rules': per, 'basis': 'traffic log on the firewall (read-only log queries, newest 2,000 sessions per rule)'}
    except Exception:   # noqa: BLE001
        pass
    try:
        evs = []
        for q in ('( eventid eq auth-success )', "( description contains 'logged in via' )"):
            evs += [dict(time=e.get('time_generated', ''), subtype=e.get('subtype', ''), object=e.get('object', ''), eventid=e.get('eventid', ''),
                         description=e.get('opaque', '') or e.get('description', '')) for e in client.logs('system', q, nlogs=nlogs)]
        if evs:
            out['auth_events'] = {'events': evs, 'since': min(e['time'] for e in evs)[:10]}
    except Exception:   # noqa: BLE001
        pass
    return out


def main(argv=None):
    p = argparse.ArgumentParser(prog='pan_health', description='Read-only PAN-OS health and best-practice check (offline from TSF, stats dump or config XML, or live read-only API)')
    p.add_argument('--tsf', help='offline: a PAN-OS tech support file (.tgz / .tar)')
    p.add_argument('--stats-dump', help='offline: a PAN-OS stats dump archive (.tgz / .tar)')
    p.add_argument('--config-xml', help='offline: a saved configuration XML export (live mode: use it instead of exporting the running config)')
    p.add_argument('--host', help='live mode: firewall management address or name')
    p.add_argument('--key-file', help='live mode: file holding a read-only API key (never pass the key itself)')
    p.add_argument('--insecure', action='store_true', help='do not verify the firewall management certificate (self-signed)')
    p.add_argument('--ca-file', help='CA bundle that signed the firewall management certificate')
    p.add_argument('--logs', action='store_true', help='also query the logs: the firewall\'s own blocked traffic, encrypted DNS per rule, administrator logins')
    p.add_argument('--hours', type=int, default=24, help='look-back for logs and jobs (default 24)')
    p.add_argument('--only', help='comma-separated areas: system,cloud,logging,content,licences,policy,best-practice')
    p.add_argument('--no-best-practice', action='store_true', help='health and licence checks only')
    p.add_argument('--md', help='write the Markdown report here (default: print it)')
    p.add_argument('--json', help='write the JSON report here')
    p.add_argument('--audit', default='pan-health-audit.jsonl', help='append every API call here (default pan-health-audit.jsonl)')
    a = p.parse_args(argv)
    if not any((a.host, a.config_xml, a.tsf, a.stats_dump)):
        p.error('give an input: --tsf <file.tgz>, --stats-dump <file.tgz>, --config-xml <file.xml>, or --host with --key-file')
    try:
        from .safety import xml_file
        cfg = xml_file(Path(a.config_xml)) if a.config_xml else None
        opts = {'own_traffic_hours': a.hours, 'job_window_h': a.hours}
        only = set(a.only.split(',')) if a.only else None
        if a.host:
            if not a.key_file:
                p.error('--host needs --key-file')
            kf = Path(a.key_file).expanduser()
            if kf.exists() and kf.stat().st_mode & 0o077:
                print(f'warning: {kf} is readable by other users - chmod 600 it', file=sys.stderr)
            client = Client(a.host, kf, verify=not a.insecure, ca_file=a.ca_file, audit_file=a.audit)
            results, meta = run(client, config_xml=cfg, options=opts, own_denied=own_denied_from_logs(client) if a.logs else None, only=only,
                                best_practice=not a.no_best_practice, provided=logs_provided(client) if a.logs else None)
        elif a.tsf:
            from .tsf import TsfSource
            src = TsfSource(Path(a.tsf))
            results, meta = run(src, config_xml=cfg, options=opts, only=only, best_practice=not a.no_best_practice)
        elif a.stats_dump:
            from .statsdump import StatsDumpSource
            src = StatsDumpSource(Path(a.stats_dump))
            results, meta = run(src, config_xml=cfg, options=opts, only=only, best_practice=not a.no_best_practice)
        else:
            results, meta = run(ConfigSource(cfg), options=opts, only=only, best_practice=not a.no_best_practice)
    except Exception as e:   # noqa: BLE001
        from .redaction import redact_text
        print('pan_health: could not run: ' + redact_text(str(e)), file=sys.stderr)
        return 3
    md = report.markdown(results, meta)
    if a.md:
        Path(a.md).write_text(md)
    else:
        print(md)
    if a.json:
        Path(a.json).write_text(report.as_json(results, meta))
    return {'ok': 0, 'info': 0, 'warn': 1, 'unknown': 1, 'bad': 2}.get(meta['overall'], 1)


if __name__ == '__main__':
    sys.exit(main())
