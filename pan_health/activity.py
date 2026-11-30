"""Evidence-led observations from PAN-OS stats reports. Report families overlap;
never add their totals together. A grouped observation is not an individual log.
"""
import collections
import ipaddress
import json
import math
import pkgutil
import re

from .engine import NotAvailable, result

_F = None
QUIC_APPS = {'quic', 'quic-base', 'gquic'}
BLOCK_ACTIONS = {'deny', 'drop', 'block', 'reset-client', 'reset-server', 'reset-both', 'block-url'}
UNKNOWN_APPS = {'unknown-tcp', 'unknown-udp', 'unknown-p2p'}
INCOMPLETE_APPS = {'incomplete', 'insufficient-data', 'not-applicable'}


def fields():
    global _F
    if _F is None:
        _F = json.loads(pkgutil.get_data(__package__, 'statsdump_fields.json'))
    return _F


def _num(v):
    """An explicit valid zero differs from absent, invalid or nonfinite evidence."""
    try:
        if v is None or isinstance(v, bool) or not str(v).strip():
            raise ValueError('missing')
        n = float(str(v).replace(',', '').strip())
        if not math.isfinite(n) or n < 0:
            raise ValueError('invalid')
        return n
    except (ValueError, TypeError, OverflowError):
        raise NotAvailable('valid nonnegative numeric field; table total unverified') from None


def _numeric_rows(rows, keys):
    for row in rows:
        for key in keys:
            _num(row.get(key))


def _optional_number(value):
    try:
        return _num(value)
    except NotAvailable:
        return None


def _table(ctx, kind):
    tabs = {k.lower(): (k, v) for k, v in ctx.get('sd_tables').items()}
    spec = fields()['tables'][kind]
    for want in spec['names']:
        name, rows = tabs.get(want.lower(), (None, None))
        if rows:
            keys = {k.lower(): k for r in rows[:50] for k in r}
            cols = {role: next((keys[a] for a in alts if a in keys), None) for role, alts in spec['fields'].items()}
            _numeric_rows(rows, [cols[k] for k in ('bytes','sessions','count') if cols.get(k)])
            return name, rows, cols
    raise NotAvailable(f"{kind} table ({' or '.join(spec['names'])})")


def _need(cols, *roles):
    miss = [r for r in roles if not cols.get(r)]
    if miss:
        raise NotAvailable(f"fields {', '.join(miss)} (statsdump_fields.json)")


def _gb(b):
    for scale, unit in ((1e9, 'GB'), (1e6, 'MB'), (1e3, 'KB')):
        if b >= scale:
            return f'{b / scale:,.1f} {unit}'
    return f'{b:,.0f} B'


def _action(value):
    v = str(value or '').strip().lower()
    return 'allowed' if v == 'allow' else 'blocked' if v in BLOCK_ACTIONS else 'unknown'


def _view(title, columns, rows, note=''):
    return dict(title=title, columns=[dict(key=k, label=l) for k, l in columns], rows=rows, note=note)


def _apps(ctx, required=('bytes', 'sessions')):
    name, rows, cols = _table(ctx, 'applications')
    _need(cols, 'app', *required)
    if not (cols.get('bytes') or cols.get('sessions')):
        raise NotAvailable('bytes / sessions field')
    agg = {}
    for r in rows:
        a = str(r.get(cols['app']) or '')
        d = agg.setdefault(a, dict(bytes=0.0, sessions=0.0, rules=set(), sub=r.get(cols.get('subcategory'), ''),
                                   tech=r.get(cols.get('technology'), ''), category=r.get(cols.get('category'), ''),
                                   risk=_optional_number(r.get(cols['risk'])) if cols.get('risk') else None, allowed_bytes=0.0, allowed_sessions=0.0,
                                   blocked_bytes=0.0, blocked_sessions=0.0, unknown_bytes=0.0, unknown_sessions=0.0))
        action = _action(r.get(cols.get('action')))
        for metric in ('bytes', 'sessions'):
            if not cols.get(metric):
                continue
            n = _num(r.get(cols.get(metric)))
            d[metric] += n
            d[action + '_' + metric] += n
        if action == 'allowed' and r.get(cols.get('rule')) and any(_num(r.get(cols[k])) for k in ('bytes','sessions') if cols.get(k)):
            d['rules'].add(str(r.get(cols['rule'])))
    return name, cols, agg


def window(ctx):
    w, tabs = ctx.get('sd_window'), ctx.get('sd_tables')
    period = w.get('period') or 'reporting period unavailable; no seven-day range has been assumed'
    return [result('activity.window', 'activity', 'Stats reporting period and evidence quality', 'info',
                   f'{period} · {len(tabs)} tables; overlapping summaries are not added together',
                   {**w, 'tables': {k: len(v) for k, v in tabs.items()}, 'denominator': 'reported aggregate rows; export completeness is not independently verified'})]


def quality(ctx):
    w, tabs = ctx.get('sd_window'), ctx.get('sd_tables')
    reported, invalid = {}, []
    for name, values in w.get('table_quality', {}).items():
        if 'rows-dropped' not in values:
            continue
        try:
            reported[name] = _num(values['rows-dropped'])
        except NotAvailable:
            invalid.append(name)
    drops = {k:v for k,v in reported.items() if v}
    unreported = sorted(set(tabs) - set(reported))
    missing = [k for k in tabs if not all(w.get('table_periods', {}).get(k, {}).get(f) for f in ('start', 'end'))]
    ev = dict(rows_dropped=drops, dropped_counts_unverified=unreported, invalid_drop_metadata=invalid, period_missing=missing, completeness='unverified; totals describe exported aggregates')
    parts = [f'{len(tabs)} tables loaded', f'{len(missing)} without an explicit start/end', f'{sum(drops.values()):,.0f} rows reported dropped in {len(reported)} tables' if reported else 'dropped-row counts unavailable']
    port_rows = tabs.get('statsv2/ApplicationNonStandardPortReport', [])
    if port_rows:
        zeros = sum(not _valid_port(r.get('dport')) for r in port_rows)
        ev.update(port_rows=len(port_rows), unusable_port_rows=zeros)
        parts.append(f'{zeros:,}/{len(port_rows):,} port rows lack a usable destination port')
    wf = tabs.get('statsv2/WildfireReport', [])
    if wf:
        ev['wildfire_named_table_subtypes'] = dict(collections.Counter(str(r.get('subtype') or 'unknown') for r in wf))
        parts.append('WildfireReport content is classified by fields/subtype, not its filename')
    return [result('activity.quality', 'activity', 'Stats data quality and interpretation limits', 'warn' if drops else 'unknown' if invalid else 'info', ' · '.join(parts), ev)]


def app_identification(ctx):
    name, cols, agg = _apps(ctx, required=())
    action_known = bool(cols.get('action'))
    key = 'allowed_bytes' if action_known and cols.get('bytes') else 'allowed_sessions' if action_known else 'bytes' if cols.get('bytes') else 'sessions'
    total = sum(d[key] for d in agg.values())
    unk = {a: d[key] for a, d in agg.items() if a.lower() in UNKNOWN_APPS}
    incomplete = {a: d[key] for a, d in agg.items() if a.lower() in INCOMPLETE_APPS}
    share = 100 * sum(unk.values()) / total if total else 0
    st = 'bad' if share > ctx.options['sd_unknown_bad_pct'] else 'warn' if share > ctx.options['sd_unknown_warn_pct'] else 'ok'
    if not total:
        st = 'info'
    rules = sorted({r for a in unk for r in agg[a]['rules']})
    return [result('activity.app_identification', 'activity', 'Unidentified traffic and incomplete identification', st,
                   f'{share:.1f}% of reported {"allowed " if action_known else "action-unknown "}{"bytes" if cols.get("bytes") else "sessions"} is unknown TCP/UDP/P2P; '
                   f'incomplete/insufficient-data kept separate · {len(agg):,} applications',
                   dict(table=name, unknown_share_pct=round(share, 2), by_app=unk, incomplete_by_app=incomplete, denominator=total, basis=key, rules=rules),
                   advice={'steps': ['Review the named rules and traffic logs to identify owners and intended applications before changing policy.']})]


def encrypted(ctx):
    name, cols, agg = _apps(ctx, required=('bytes',))
    total = sum(d['bytes'] for d in agg.values())
    enc = {a: d['bytes'] for a, d in agg.items() if a.lower() in set(fields()['encrypted_apps']) | QUIC_APPS or str(d['sub']).lower() in fields()['encrypted_subcategories']}
    share = 100 * sum(enc.values()) / total if total else 0
    return [result('activity.encrypted', 'activity', 'Traffic classified as SSL or encrypted tunnels', 'info',
                   f'{share:.1f}% of reported application bytes ({_gb(sum(enc.values()))}) · application labels do not measure decryption or inspection coverage',
                   dict(table=name, encrypted_pct=round(share, 1), basis='reported application bytes, all actions', by_app=enc, inspection_coverage='unavailable'))]


def risky_apps(ctx):
    name, cols, agg = _apps(ctx)
    found, review = {}, False
    for a, d in agg.items():
        if not (d['bytes'] or d['sessions']):
            continue
        for cls, spec in fields()['risky_classes'].items():
            if cls == 'generative AI':
                continue
            if str(d['sub']).lower() in spec.get('subcategory', []) or str(d['tech']).lower() in spec.get('technology', []) or any(re.search(p, a, re.I) for p in spec.get('apps', [])):
                found.setdefault(cls, []).append(a)
                review = review or bool(d['allowed_bytes'] or d['allowed_sessions'])
                break
    rows = [dict(application=a, category=cls, allowed=_gb(agg[a]['allowed_bytes']), blocked=_gb(agg[a]['blocked_bytes']), unknown=_gb(agg[a]['unknown_bytes']))
            for cls, apps in found.items() for a in sorted(apps, key=lambda a: -agg[a]['bytes'])[:6]]
    return [result('activity.risky_apps', 'activity', 'Application classes that need an owner decision', 'review' if review else 'info',
                   '; '.join(f'{c}: {", ".join(v[:4])}' for c, v in found.items()) or 'none of these classes observed in the exported rows',
                   dict(table=name, classes=found, view_tables=[_view('Application classes', [('application', 'Application'), ('category', 'Class'), ('allowed', 'Allowed'), ('blocked', 'Blocked'), ('unknown', 'Action unknown')], rows)]),
                   advice={'steps': ['Confirm which applications are sanctioned. Review allowed usage separately from blocked observations.']})]


def genai(ctx):
    name, cols, agg = _apps(ctx)
    spec = fields()['risky_classes']['generative AI']
    ai = {a: d for a, d in agg.items() if (str(d['sub']).lower() in spec['subcategory'] or any(re.search(p, a, re.I) for p in spec['apps'])) and (d['bytes'] or d['sessions'])}
    rows = [dict(application=a, allowed=_gb(d['allowed_bytes']), blocked=_gb(d['blocked_bytes']), unknown=_gb(d['unknown_bytes'])) for a, d in sorted(ai.items(), key=lambda x: -x[1]['bytes'])[:10]]
    return [result('activity.genai', 'activity', 'Observed generative AI application usage', 'info',
                   f'{len(ai)} applications, {_gb(sum(d["bytes"] for d in ai.values()))} reported; usage does not establish sensitive data disclosure' if ai else 'no generative AI applications observed in the exported rows',
                   dict(table=name, apps={a: {k: v for k, v in d.items() if k != 'rules'} for a, d in ai.items()},
                        view_tables=[_view('AI applications', [('application', 'Application'), ('allowed', 'Allowed'), ('blocked', 'Blocked'), ('unknown', 'Action unknown')], rows)]))]


def quic(ctx):
    name, cols, agg = _apps(ctx)
    apps = {a: d for a, d in agg.items() if a.lower() in QUIC_APPS and (d['bytes'] or d['sessions'])}
    q = {k: sum(d[k] for d in apps.values()) for k in ('bytes', 'sessions', 'allowed_bytes', 'allowed_sessions', 'blocked_bytes', 'blocked_sessions', 'unknown_bytes', 'unknown_sessions')}
    rules = sorted({r for d in apps.values() for r in d['rules']})
    status = 'review' if q['allowed_bytes'] or q['allowed_sessions'] else 'info' if q['unknown_bytes'] or q['unknown_sessions'] else 'ok'
    return [result('activity.quic', 'activity', 'QUIC application traffic and policy action', status,
                   f'Allowed {_gb(q["allowed_bytes"])}, {q["allowed_sessions"]:,.0f} sessions; blocked {_gb(q["blocked_bytes"])}; action unknown {_gb(q["unknown_bytes"])}'
                   if apps else 'no QUIC-family activity observed in the exported application rows',
                   dict(table=name, quic=q, by_app={a: {k: v for k, v in d.items() if k != 'rules'} for a, d in apps.items()}, rules=rules),
                   advice={'steps': ['Review allowed QUIC against the site inspection policy and the capabilities of this firewall release. Confirm application dependencies and impact before changing rules.']})]


SEV = ['critical', 'high', 'medium', 'low', 'informational']


def _threat_evidence(rows, cols):
    sev, top, contexts = {}, {}, {}
    for r in rows:
        s, n = str(r.get(cols['severity']) or 'unknown').lower(), _num(r.get(cols.get('count'))) if cols.get('count') else 1
        sev[s] = sev.get(s, 0) + n
        k = str(r.get(cols['name']) or 'unknown')
        if s in ('critical', 'high'):
            top[k] = top.get(k, 0) + n
        key = (s, k, str(r.get('subtype') or ''), str(r.get('app') or ''), str(r.get('from') or ''), str(r.get('to') or ''), str(r.get('vsys') or 'unattributed'))
        contexts[key] = contexts.get(key, 0) + n
    ordered = sorted(contexts.items(), key=lambda x: (SEV.index(x[0][0]) if x[0][0] in SEV else 9, -x[1]))[:12]
    display = [dict(severity=k[0], threat=k[1], subtype=k[2], application=k[3], zones=f'{k[4]} → {k[5]}', vsys=k[6], count=f'{v:,.0f}') for k, v in ordered]
    return dict(by_severity=sev, top_critical_high=dict(sorted(top.items(), key=lambda x: -x[1])[:20]), blocking_outcome='unavailable' if not cols.get('action') else 'see exported action fields',
                view_tables=[_view('Threat observations', [('severity', 'Severity'), ('threat', 'Detection'), ('subtype', 'Type'), ('application', 'Application'), ('zones', 'Zones'), ('vsys', 'Vsys'), ('count', 'Events')], display,
                                  'Grouped detection counts; no infection or blocking outcome is inferred.')])


def threats(ctx):
    name, rows, cols = _table(ctx, 'threats')
    _need(cols, 'name', 'severity', 'count')
    ev = _threat_evidence(rows, cols)
    allowed = [r for r in rows if str(r.get(cols.get('action')) or '').lower() in ('alert', 'allow') and str(r.get(cols['severity'])).lower() in ('critical', 'high') and _num(r.get(cols.get('count'))) > 0]
    sev = ev['by_severity']
    return [result('activity.threats', 'activity', 'Threat detections in the reporting period', 'bad' if allowed else 'warn' if sev.get('critical') or sev.get('high') else 'info',
                   ', '.join(f'{k} {sev[k]:,.0f}' for k in SEV if sev.get(k)) + (' · critical/high records include alert/allow actions' if allowed else ' · blocking outcome unavailable' if not cols.get('action') else ' · see recorded actions'),
                   dict(table=name, **ev))]


def additional_threats(ctx):
    name, rows, cols = _table(ctx, 'additional_threats')
    _need(cols, 'name', 'severity', 'count')
    ev = _threat_evidence(rows, cols)
    subtypes = collections.Counter()
    for r in rows:
        subtypes[str(r.get('subtype') or 'unknown')] += _num(r.get(cols.get('count')))
    return [result('activity.additional_threats', 'activity', 'Additional threat-report context', 'info',
                   f'{len(rows):,} grouped rows in the WildfireReport-named table; ' + ', '.join(sorted(subtypes)) + ' · shown separately; overlap with ThreatReport is unknown',
                   dict(table=name, by_subtype=dict(subtypes), **ev, wildfire_verdicts='not established by this table', added_to_threat_totals=False))]


def malicious_urls(ctx):
    name, rows, cols = _table(ctx, 'url_categories')
    _need(cols, 'category', 'count')
    bad = {}
    for r in rows:
        k = str(r.get(cols['category']) or '').lower()
        if k in fields()['malicious_url_categories']:
            bad[k] = bad.get(k, 0) + (_num(r.get(cols.get('count'))) if cols.get('count') else 1)
    domains, contexts, domain_table = {}, {}, ''
    try:
        domain_table, detailed, dc = _table(ctx, 'url_domains')
        for r in detailed:
            k = str(r.get(dc.get('category')) or '').lower()
            if k not in fields()['malicious_url_categories']:
                continue
            domain = str(r.get(dc.get('domain')) or 'unknown')
            n = _num(r.get(dc.get('count')))
            domains.setdefault(k, {})[domain] = domains.get(k, {}).get(domain, 0) + n
            key = (k, domain, str(r.get('app') or ''), str(r.get('from') or ''), str(r.get('to') or ''), str(r.get('vsys') or 'unattributed'))
            contexts[key] = contexts.get(key, 0) + n
    except NotAvailable:
        pass
    display = [dict(category=k[0], domain=k[1], application=k[2], zones=f'{k[3]} → {k[4]}', vsys=k[5], count=f'{v:,.0f}') for k, v in sorted(contexts.items(), key=lambda x: -x[1])[:12]]
    return [result('activity.malicious_urls', 'activity', 'Malicious and risky URL-category observations', 'warn' if bad else 'info',
                   (', '.join(f'{k} {v:,.0f}' for k, v in sorted(bad.items(), key=lambda x: -x[1])) or 'none in the exported category rows') + ' · blocking outcome unavailable; check URL logs',
                   dict(table=name, domain_table=domain_table, hits=bad, top_domains={k: dict(sorted(v.items(), key=lambda x: -x[1])[:10]) for k, v in domains.items()},
                        view_tables=[_view('URL context', [('category', 'Category'), ('domain', 'Domain'), ('application', 'Application'), ('zones', 'Zones'), ('vsys', 'Vsys'), ('count', 'Observations')], display,
                                           'Category and domain reports have separate totals/windows; they are not added together.')]))]


def files(ctx):
    name, rows, cols = _table(ctx, 'files')
    _need(cols, 'name', 'count')
    grouped, pe = {}, {}
    for r in rows:
        n = str(r.get(cols['name']) or 'unknown')
        count = _num(r.get(cols.get('count'))) if cols.get('count') else 1
        key = (n, str(r.get(cols.get('app')) or ''), str(r.get(cols.get('direction')) or 'unknown'), str(r.get('from') or ''), str(r.get('to') or ''), str(r.get('vsys') or 'unattributed'))
        grouped[key] = grouped.get(key, 0) + count
        if re.search(r'PE File|Windows Executable|DLL|MSI|Script|PowerShell|Batch', n, re.I):
            pe[n] = pe.get(n, 0) + count
    display = [dict(filetype=k[0], application=k[1], direction=k[2], zones=f'{k[3]} → {k[4]}', vsys=k[5], count=f'{v:,.0f}') for k, v in sorted(grouped.items(), key=lambda x: -x[1])[:12]]
    return [result('activity.files', 'activity', 'File-type and transfer-direction observations', 'info',
                   f'{sum(grouped.values()):,.0f} reported file events; {sum(pe.values()):,.0f} executable/script observations · completion and blocking outcome unavailable',
                   dict(table=name, files=pe, view_tables=[_view('File observations', [('filetype', 'File type'), ('application', 'Application'), ('direction', 'Direction'), ('zones', 'Zones'), ('vsys', 'Vsys'), ('count', 'Events')], display)]))]


def _rule_rows(ctx):
    name, rows, cols = _table(ctx, 'applications')
    _need(cols, 'rule', 'app', 'action')
    grouped = {}
    for r in rows:
        key = (str(r.get('vsys') or 'unattributed'), str(r.get(cols['rule']) or 'unnamed'), _action(r.get(cols['action'])))
        d = grouped.setdefault(key, dict(vsys=key[0], rule=key[1], action=key[2], bytes=0.0, sessions=0.0, apps=set(), zones=set(), unknown_bytes=0.0))
        b, s, a = _num(r.get(cols.get('bytes'))), _num(r.get(cols.get('sessions'))), str(r.get(cols['app']) or '')
        d['bytes'] += b
        d['sessions'] += s
        if b or s:
            d['apps'].add(a)
            d['zones'].add(f'{r.get("from", "?")} → {r.get("to", "?")}')
        if a.lower() in UNKNOWN_APPS:
            d['unknown_bytes'] += b
    return name, [r for r in grouped.values() if r['bytes'] or r['sessions']]


def overview(ctx):
    name, cols, agg = _apps(ctx)
    display = [dict(application=a, allowed=_gb(d['allowed_bytes']), blocked=_gb(d['blocked_bytes']), unknown=_gb(d['unknown_bytes']), sessions=f'{d["sessions"]:,.0f}', bytes=d['bytes']) for a, d in sorted(agg.items(), key=lambda x: -x[1]['bytes'])[:10]]
    totals = {action: {k: sum(d[action + '_' + k] for d in agg.values()) for k in ('bytes', 'sessions')} for action in ('allowed', 'blocked', 'unknown')}
    views = [_view('Leading applications', [('application', 'Application'), ('allowed', 'Allowed'), ('blocked', 'Blocked'), ('unknown', 'Action unknown'), ('sessions', 'Sessions')], display, 'Bytes and sessions from the selected application report only; ranked by reported bytes.')]
    try:
        _, rules = _rule_rows(ctx)
        rules.sort(key=lambda r: -r['bytes'])
        views.append(_view('Leading rules by reported traffic', [('vsys', 'Vsys'), ('rule', 'Rule'), ('action', 'Action'), ('volume', 'Traffic'), ('sessions_text', 'Sessions'), ('zone_text', 'Zones')],
                           [dict(vsys=r['vsys'], rule=r['rule'], action=r['action'], volume=_gb(r['bytes']), sessions_text=f'{r["sessions"]:,.0f}', zone_text=', '.join(sorted(r['zones']))) for r in rules[:10]]))
    except NotAvailable:
        pass
    return [result('activity.overview', 'activity', 'Traffic overview: applications, rules and actions', 'info',
                   f'{_gb(sum(d["bytes"] for d in agg.values()))}, {sum(d["sessions"] for d in agg.values()):,.0f} reported sessions; {len(agg)} applications · totals describe this application table',
                   dict(table=name, totals_by_action=totals, view_tables=views))]


def breakdowns(ctx):
    name, cols, agg = _apps(ctx, required=('bytes',))
    views = []
    for field, title in (('category', 'Application categories'), ('sub', 'Application subcategories'), ('tech', 'Application technologies'), ('risk', 'Application risk ratings')):
        values = {}
        for d in agg.values():
            key = str(d.get(field) or 'unavailable')
            values[key] = values.get(key, 0) + d['bytes']
        display = [dict(label=k, volume=_gb(v), bytes=v) for k, v in sorted(values.items(), key=lambda x: -x[1])[:10]]
        views.append(_view(title, [('label', 'Classification'), ('volume', 'Reported bytes')], display, 'Derived from the application table; overlaps the traffic overview. Classification alone is not a fault.'))
    return [result('activity.breakdowns', 'activity', 'Application classification context', 'info', 'Category, technology and risk breakdowns of the same reported application traffic', dict(table=name, view_tables=views))]


def countries(ctx):
    tabs, views, sources = ctx.get('sd_tables'), [], []
    for table, key, title in (('SourceCountryReport', 'srcloc', 'Reported source locations'), ('DestinationCountryReport', 'dstloc', 'Reported destination locations')):
        if not tabs.get(table):
            continue
        _numeric_rows(tabs[table], ['bytes','sessions'])
        sources.append(table)
        values = {}
        for r in tabs[table]:
            loc = str(r.get(key) or 'unknown')
            try:
                candidate = loc.split('-')[0]
                if ipaddress.ip_address(candidate).is_private:
                    loc = 'Private/reserved address range'
            except ValueError:
                pass
            d = values.setdefault(loc, dict(bytes=0.0, sessions=0.0))
            d['bytes'] += _num(r.get('bytes'))
            d['sessions'] += _num(r.get('sessions'))
        display = [dict(location=k, volume=_gb(v['bytes']), sessions=f'{v["sessions"]:,.0f}', bytes=v['bytes']) for k, v in sorted(values.items(), key=lambda x: -x[1]['bytes'])[:10]]
        views.append(_view(title, [('location', 'Location'), ('volume', 'Traffic'), ('sessions', 'Sessions')], display, 'Device-wide location aggregates. Geography alone is not evidence of malicious traffic; source and destination totals overlap.'))
    if not views:
        raise NotAvailable('source/destination location reports')
    return [result('activity.countries', 'activity', 'Traffic location context', 'info', 'Leading source/destination locations; device-wide context, displayed once', dict(tables=sources, view_tables=views))]


def _valid_port(value):
    s = str(value or '')
    return int(s) if re.fullmatch(r'[0-9]{1,5}', s) and 1 <= int(s) <= 65535 else None


def ports(ctx):
    name, rows, cols = _table(ctx, 'ports')
    usable = [r for r in rows if _valid_port(r.get('dport'))]
    display = [dict(vsys=str(r.get('vsys') or 'unattributed'), application=str(r.get('app') or ''), port=str(r['dport']), rule=str(r.get('rule') or ''), action=_action(r.get('action')), volume=_gb(_num(r.get('bytes'))), sessions=f'{_num(r.get("sessions")):,.0f}')
               for r in sorted(usable, key=lambda r: -_num(r.get('bytes')))[:12]]
    return [result('activity.ports', 'activity', 'Application and destination-port observations', 'info',
                   f'{len(usable):,}/{len(rows):,} grouped rows have usable ports; {len(rows)-len(usable):,} zero/invalid-port rows excluded',
                   dict(table=name, usable_rows=len(usable), excluded_rows=len(rows)-len(usable), transport='unavailable unless exported', view_tables=[_view('Usable port observations', [('vsys', 'Vsys'), ('application', 'Application'), ('port', 'Port'), ('rule', 'Rule'), ('action', 'Action'), ('volume', 'Traffic'), ('sessions', 'Sessions')], display)]))]


CHECKS = [('activity.window', 'activity', 'Stats reporting period', window),
          ('activity.quality', 'activity', 'Stats data quality', quality),
          ('activity.overview', 'activity', 'Traffic overview', overview),
          ('activity.app_identification', 'activity', 'Unidentified traffic', app_identification),
          ('activity.encrypted', 'activity', 'Encrypted application labels', encrypted),
          ('activity.risky_apps', 'activity', 'Application classes', risky_apps),
          ('activity.genai', 'activity', 'Generative AI', genai),
          ('activity.quic', 'activity', 'QUIC application traffic', quic),
          ('activity.threats', 'activity', 'Threat observations', threats),
          ('activity.additional_threats', 'activity', 'Additional threat-report context', additional_threats),
          ('activity.malicious_urls', 'activity', 'URL observations', malicious_urls),
          ('activity.files', 'activity', 'File observations', files),
          ('activity.ports', 'activity', 'Port observations', ports),
          ('activity.breakdowns', 'activity', 'Application classifications', breakdowns),
          ('activity.countries', 'activity', 'Location context', countries)]


def _outside_defaults(definitions, port):
    """Port-number comparison only: transport is absent in many stats exports.
    None means definitions contain dynamic/unknown syntax or no usable defaults.
    """
    known, uncertain = False, False
    for definition in definitions:
        parts = definition.split('/')
        if len(parts) < 2:
            uncertain = True
            continue
        for segment in parts[1].split(','):
            if segment.isdigit():
                known = True
                if int(segment) == port:
                    return False
            elif re.fullmatch(r'\d+-\d+', segment):
                lo, hi = map(int, segment.split('-'))
                known = True
                if lo <= port <= hi:
                    return False
            else:
                uncertain = True
    return True if known and not uncertain else None


def correlate(root, tables, defaults, eligible, periods):
    """Scoped exact rule-name joins against a captured configuration, never a
    claim about protection during the historical reporting window.
    """
    from . import bestpractice, scope
    eligible = set(eligible)
    invalid_numeric = {}
    for candidate in ('statsv2/ApplicationReport','statsv2/ApplicationNonStandardPortReport'):
        if candidate not in eligible:
            continue
        try:
            _numeric_rows(tables.get(candidate, []), ['bytes','sessions'])
        except NotAvailable:
            eligible.discard(candidate); invalid_numeric[candidate] = 'numeric fields unavailable or invalid; correlation omitted'
    audits = {v: bestpractice.Audit(scope.select(root, d, v)) for d, v in scope.scopes(root)}
    name = 'statsv2/ApplicationReport'
    raw = tables.get(name, []) if name in eligible else []
    grouped, omitted = {}, collections.Counter()
    for r in raw:
        if _action(r.get('action')) != 'allowed' or not (_num(r.get('bytes')) or _num(r.get('sessions'))):
            continue
        vsys, rule = str(r.get('vsys') or ''), str(r.get('rule') or '')
        key = (vsys, rule)
        d = grouped.setdefault(key, dict(vsys=vsys or 'unattributed', rule=rule or 'unnamed', bytes=0.0, sessions=0.0, apps=set(), unknown_bytes=0.0, uuids=set()))
        d['bytes'] += _num(r.get('bytes'))
        d['sessions'] += _num(r.get('sessions'))
        d['apps'].add(str(r.get('app') or 'unknown'))
        if str(r.get('app') or '').lower() in UNKNOWN_APPS:
            d['unknown_bytes'] += _num(r.get('bytes'))
        if r.get('rule_uuid') or r.get('rule-uuid'):
            d['uuids'].add(str(r.get('rule_uuid') or r.get('rule-uuid')))
    output, ranked, matched = [], [], {}
    kinds = ('virus', 'spyware', 'vulnerability', 'url-filtering', 'file-blocking', 'wildfire-analysis')
    for (vsys, rule), d in grouped.items():
        audit = audits.get(vsys)
        matches = [e for e in audit.rules if e.get('name') == rule] if audit else []
        reason = 'missing/unknown vsys' if not audit else 'rule absent or ambiguous in captured configuration' if len(matches) != 1 else ''
        e = matches[0] if len(matches) == 1 else None
        if e is not None:
            config_uuid = e.get('uuid') or e.findtext('uuid')
            if d['uuids'] and (not config_uuid or d['uuids'] != {config_uuid}):
                reason = 'rule UUID does not uniquely match the captured configuration'
            elif e.findtext('disabled') == 'yes' or e.findtext('action') != 'allow':
                reason = 'captured rule is disabled or no longer allows traffic'
        if reason:
            omitted[reason] += 1
            output.append(dict(vsys=d['vsys'], rule=d['rule'], volume=_gb(d['bytes']), bytes=d['bytes'], sessions=f'{d["sessions"]:,.0f}', match=reason,
                               gaps='not correlated', apps=', '.join(sorted(d['apps'])[:8]), priority=-1))
            continue
        matched[(vsys, rule)] = (audit, e)
        refs = {kind: audit.rule_profiles(e, kind) for kind in kinds}
        missing = [kind for kind, attached in refs.items() if not attached]
        own = rule in audit.own
        broad_app = 'any' in bestpractice.m(e, 'application')
        broad_service = 'any' in bestpractice.m(e, 'service')
        no_profiles = len(missing) == len(kinds) and not own
        priority = (4 if no_profiles else 0) + int(broad_app) + int(broad_service) + int(bool(d['unknown_bytes']))
        gaps = ['application ANY'] if broad_app else []
        if broad_service:
            gaps.append('service ANY')
        if own:
            gaps.append('firewall-own infrastructure rule; profile gap not inferred')
        elif missing:
            gaps.append('no attachment: ' + ', '.join(missing))
        if d['unknown_bytes']:
            gaps.append('unknown traffic ' + _gb(d['unknown_bytes']))
        row = dict(vsys=vsys, rule=rule, volume=_gb(d['bytes']), bytes=d['bytes'], sessions=f'{d["sessions"]:,.0f}', match='exact vsys + rule name' + (' + UUID' if d['uuids'] else ''),
                   gaps='; '.join(gaps) or 'no broad application/service or missing attachment identified', apps=', '.join(sorted(d['apps'])[:8]), priority=priority,
                   profile_references=refs, unknown_bytes=d['unknown_bytes'], no_profiles=no_profiles)
        ranked.append(row)
    ranked.sort(key=lambda r: (-r['priority'], -r['unknown_bytes'], -r['bytes'], r['vsys'], r['rule']))
    unmatched = sorted(output, key=lambda r: (-r['bytes'], r['vsys'], r['rule']))
    output = ranked[:20] + unmatched[:10]
    note = 'Observed allowed traffic matched to the captured configuration. Rule names and profiles may have changed during the reporting window. Attachment does not establish inspection efficacy or licence entitlement.'
    ev = dict(table=name, table_period=periods.get(name, {}), matched_rules=len(ranked), unmatched_rules=sum(omitted.values()), omitted_reasons=dict(omitted), numeric_exclusions=invalid_numeric,
              join='unique exact vsys + rule name; UUID also required when exported', licence_source='tech support file only',
              matched_observations=ranked, unmatched_observations=unmatched,
              traffic_context=sorted((r for r in ranked if r['priority'] > 0), key=lambda r: (-r['bytes'], r['vsys'], r['rule']))[:5],
              view_tables=[_view('Rules to review, ranked by configuration exposure then traffic', [('vsys', 'Vsys'), ('rule', 'Rule'), ('volume', 'Allowed traffic'), ('sessions', 'Sessions'), ('gaps', 'Captured configuration / observation'), ('match', 'Match')], output, note)])
    status = 'unknown' if name in invalid_numeric else 'warn' if any(r.get('no_profiles') for r in ranked) else 'review' if any(r['priority'] for r in ranked) else 'info'
    rules_result = result('activity.rule_priorities', 'activity', 'Observed traffic matched to captured rules', status,
                          f'{len(ranked)} matching rules, {sum(omitted.values())} unmatched; priorities combine recorded configuration gaps with observed allowed traffic' if raw else 'rule correlation unavailable: ' + (invalid_numeric.get(name) or ('application report period is incompatible or unknown' if name not in eligible else 'no detailed application rows')), ev,
                          advice={'steps': ['Review the highest-priority rules and confirm their current owners, scope and attached profiles. Verify current policy and licence status before planning changes.']})
    port_name, observations = 'statsv2/ApplicationNonStandardPortReport', []
    port_counts = collections.Counter()
    if port_name in eligible:
        for r in tables.get(port_name, []):
            port = _valid_port(r.get('dport'))
            if not port or _action(r.get('action')) != 'allowed' or not (_num(r.get('bytes')) or _num(r.get('sessions'))):
                continue
            vsys, rule, app = str(r.get('vsys') or ''), str(r.get('rule') or ''), str(r.get('app') or '')
            pair = matched.get((vsys, rule))
            if pair and (r.get('rule_uuid') or r.get('rule-uuid')):
                exported_uuid = str(r.get('rule_uuid') or r.get('rule-uuid'))
                if exported_uuid != (pair[1].get('uuid') or pair[1].findtext('uuid')):
                    pair = None
            if not pair:
                verdict, service = 'rule match unavailable', 'unavailable'
            else:
                audit, entry = pair
                local = list(audit.root.findall('shared/application/entry')) + list(audit.vs.findall('application/entry'))
                custom = next((e for e in reversed(local) if e.get('name') == app), None)
                defs = [(m.text or '').strip() for tag in ('port', 'extended-port') for m in custom.findall('default/' + tag + '/member')] if custom is not None else defaults.get(app, [])
                outside = _outside_defaults(defs, port)
                verdict = 'outside exported default port numbers; review' if outside is True else 'within exported default port numbers; port-number comparison' if outside is False else 'application defaults unavailable/dynamic'
                service = ', '.join(bestpractice.m(entry, 'service')) or 'unavailable'
            port_counts[verdict] += 1
            observations.append(dict(vsys=vsys or 'unattributed', rule=rule, application=app, port=str(port), volume=_gb(_num(r.get('bytes'))), bytes=_num(r.get('bytes')), service=service, comparison=verdict))
    observations.sort(key=lambda r: ('outside exported' not in r['comparison'], -r['bytes']))
    port_result = result('activity.port_context', 'activity', 'Observed ports and captured application defaults', 'unknown' if port_name in invalid_numeric else 'review' if any(k.startswith('outside exported') for k in port_counts) else 'info',
                         f'{len(observations)} allowed grouped rows compared with recorded application default port numbers' if port_name in eligible else 'port correlation unavailable: ' + (invalid_numeric.get(port_name) or 'report period is incompatible or unknown'),
                         dict(table=port_name, table_period=periods.get(port_name, {}), comparisons=dict(port_counts), numeric_exclusions=invalid_numeric,
                              view_tables=[_view('Application port review', [('vsys', 'Vsys'), ('application', 'Application'), ('port', 'Port'), ('rule', 'Rule'), ('service', 'Configured service'), ('comparison', 'Port-number comparison'), ('volume', 'Traffic')], observations[:15],
                                                'Port zero is excluded. Definitions come from the TSF content or custom applications. Without transport, an in-range port is not proof of application-default enforcement; configured service objects are shown for review.')]))
    return [rules_result, port_result]
