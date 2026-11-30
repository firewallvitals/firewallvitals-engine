from .redaction import redact_text
"""The checks. Each takes the run context and returns result rows; CHECKS is the registry (add a check = add one line)."""
import datetime as dt
import hashlib
import ipaddress
import re

from . import bestpractice, deep, parse, registry, profile_settings
from .engine import NotAvailable, result

OWN_FIX = ('Allow the missing App-IDs on the security rule that permits the firewall\'s own traffic (source = the service-route address), '
           'and allow the certificate revocation checks (OCSP / CRL over HTTP, App-ID web-browsing or ocsp) to the certificate authority hosts '
           'listed - without them cloud clients drop the connection after the TLS handshake.')


def _valid(ctx):
    """Registry ids of the licences this firewall can use now (exact names, tiers and dependencies resolved - registry.valid_licences);
    None when the source holds no licence list (a configuration export): then nothing is ever called NOT LICENSED (1.8.0)."""
    # Context caches the data; record these dependencies for every consumer.
    lic = ctx.try_get('licences')
    capture = parse.fw_now(ctx.try_get('system', {}) or {}, required=False)
    if '_licences_valid' not in ctx._cache:
        ctx._cache['_licences_valid'] = registry.valid_licences(lic, registry.licence_capture_day(ctx.try_get('system', {}) or {})) if lic else None
    return ctx._cache['_licences_valid']


def held(names, valid):
    """Licence names of a registry entry (endpoints.json 'licences') this firewall holds, by registry id with tiers resolved
    ('DNS Security' is held through Advanced DNS Security). Names that are no licence ('free service', 'support') are not held."""
    return [n for n in names if valid and set(registry.licence_ids(n)) & valid]


def gate(rows, ctx, bp=False):
    """Keep a component observation separate from its local entitlement basis."""
    if not any(registry.licence_gate(('bestpractice.' if bp else '') + r['check_id']) for r in rows):
        return rows
    return gate_rows(rows, _valid(ctx), bp)


def gate_rows(rows, valid, bp=False):
    """Missing local grants leave applicability unverified; retain the original observation."""
    if valid is None:
        return rows
    entitled = getattr(valid, 'entitled', valid)
    uncertain = getattr(valid, 'uncertain', set())
    for r in rows:
        g = registry.licence_gate(('bestpractice.' if bp else '') + r['check_id'])
        if not g or set(g['needs']) & valid:
            continue
        if not bp and r.get('evidence', {}).get('licence_basis'):
            continue
        reason = ('licence recorded; prerequisite or deployment scope unverified' if set(g['needs']) & entitled else
                  'licence match or term unverified' if set(g['needs']) & uncertain else
                  'required subscription record not found in supplied inventory; applicability unverified')
        previous = r['status']
        offer = registry.licence_offer(g['needs'], g.get('note', ''))
        if bp:
            r.update(status='untested', verdict_if_licensed=previous, recommendation='', licence=offer,
                     evidence=reason + ' · ' + str(r['evidence']))
        else:
            r.update(status='unknown', licence=offer, summary=reason + ' · ' + r['summary'], fix='',
                     evidence={**(r.get('evidence') or {}), 'observed_check_status': previous,
                               'verdict_if_licensed': previous, 'licence_basis': reason})
        r.pop('advice', None)
    return rows


def short(name):
    return re.sub(r'\s*\(.*?\)', '', (name or '').split(' - ')[0]).strip()


def _passive(ctx):
    ha = ctx.try_get('ha', {}) or {}
    return ha.get('enabled') == 'yes' and ha.get('state', '').lower() in ('passive', 'non-functional', 'suspended')


def _uptime(ctx):
    return parse.uptime_s((ctx.try_get('system', {}) or {}).get('uptime'))


def identity(ctx):
    s = ctx.get('system')
    up = parse.uptime_s(s.get('uptime'))
    note = ' · restarted less than an hour ago - cloud connections can take a while to come up' if up is not None and up < 3600 else ''
    return [result('system.identity', 'system', 'Firewall identity and uptime', 'info',
                   f"{s.get('model', '?')} {s.get('hostname', '?')} · PAN-OS {s.get('sw-version', '?')}" + (f" · up {s['uptime']}" if s.get('uptime') else '') + note,
                   {k: s.get(k) for k in ('hostname', 'model', 'serial', 'sw-version', 'uptime', 'time', 'cloud-mode', 'ip-address')})]


def platform_capacity(ctx):
    system = ctx.try_get('system', {}) or {}
    if not system.get('model'):
        return []
    capture = parse.fw_now(system, required=False)
    profile = registry.platform_profile(system, ctx.try_get('licences', []) or [], registry.licence_capture_day(ctx.try_get('system', {}) or {}))
    policy = profile['hardware_policy']
    now = dt.date.today().isoformat()
    status = 'review' if profile['conflicts'] or profile['platform'] in ('unresolved', 'management appliance') else 'info'
    lifecycle = 'not established in this catalogue; no vendor support conclusion inferred'
    if policy:
        lifecycle = f"sale ends {policy['eos']}; hardware EOL {policy['eol']}; last PAN-OS {policy['last_os']}"
        if now > policy['eol']:
            status = 'bad'
        train = _train(system.get('sw-version'))
        if train and train > _train(policy['last_os']):
            status = 'bad'
            profile['conflicts'].append('Captured PAN-OS exceeds the documented last release for this exact hardware model.')
    profile['hardware_lifecycle'] = lifecycle
    profile['lifecycle_assessed_on'] = now
    facts = [('Platform', profile['platform']), ('Model in file', profile['model'])]
    if profile['platform'] == 'VM-Series':
        facts += [('Capacity model', profile['capacity_model']), ('Runtime VM capacity', profile['runtime_capacity'] or 'unavailable'),
                  ('Licence capacity description', ', '.join(profile['licence_capacity_descriptions']) or 'unavailable'),
                  ('Capacity term', profile['capacity_term']), ('Purchasing channel', profile['purchasing_channel']), ('Channel format match', profile['channel_format_match']),
                  ('Channel confidence', profile['channel_confidence']), ('Fixed-model lifecycle', profile['fixed_model_lifecycle'])]
    if profile['platform'] == 'PA-Series hardware':
        facts += [('Hardware lifecycle', lifecycle)]
    facts += [('Support entitlement', profile['support']), ('Multi-vsys in file', profile['observed'].get('multi-vsys', 'unavailable'))]
    if profile['conflicts']:
        facts.append(('Evidence needs review', ' '.join(profile['conflicts'])))
    summary = profile['platform'] + ' ' + profile['model']
    summary += (' · ' + profile['capacity_model'] + ' capacity · ' + profile['channel_format_match'] + ' channel-format evidence') if profile['platform'] == 'VM-Series' else ' · ' + lifecycle
    return [result('system.platform', 'system', 'Platform and capacity', status, summary,
                   {'platform_profile': profile, 'view_tables': [{'title': 'Platform and capacity evidence',
                    'columns': [{'key': 'field', 'label': 'Field'}, {'key': 'value', 'label': 'Observed / interpreted'}],
                    'rows': [{'field': k, 'value': v} for k, v in facts],
                    'note': 'Licence state is a captured observation. Hardware lifecycle is assessed now against the dated exact-model catalogue. Purchase, payment, cloud contract and actual support coverage remain separate.'}]},
                   'Reconcile the captured capacity, licensing and model evidence before applying lifecycle or deployment changes.' if profile['conflicts'] else '')]


def _train(v):
    m = re.match(r'^\s*(\d+)\.(\d+)(?:\.(\d+))?', v or '')
    return (int(m.group(1)), int(m.group(2))) if m else None


def version_support(ctx):
    """Support level of the PAN-OS release (versions.json): full / tested soon / best effort (end of life) / legacy / unsupported / newer than known."""
    s = ctx.try_get('system', {}) or {}
    sw = (s.get('sw-version') or '').strip()
    try:
        cfg = ctx.config()
    except Exception:   # noqa: BLE001
        cfg = None
    cfg_ver = (cfg.get('version') or '').strip() if cfg is not None else ''
    version_scope = registry.assessment_version_scope(s, cfg)
    if not version_scope['allowed']:
        return [result('system.version_support', 'system', 'PAN-OS assessment range', 'unknown',
                       version_scope['reason'], dict(version_scope=version_scope, health_checks_run=False),
                       'Use a PAN-OS 10, 11 or 12 file with matching recorded version evidence.')]
    basis = 'show system info' if sw else 'configuration file version' if cfg_ver else ''
    t = _train(sw or cfg_ver)
    title = 'PAN-OS version support (this engine and the vendor)'
    if not t:
        return [result('system.version_support', 'system', title, 'unknown', 'PAN-OS version not found in this input')]
    v = registry.versions()
    key = f'{t[0]}.{t[1]}'
    sup = v['support']
    rel = {r['release'].split('-')[0]: r for r in v['releases'] if r.get('release')}
    known = sorted((_train(k) for k in rel if _train(k)), reverse=True)
    r = rel.get(key, {})
    today = dt.date.today()   # vendor lifecycle is judged NOW (an old file of a release that is end of life today must say so)
    eol = dt.date.fromisoformat(r['eol']) if r.get('eol') else None
    ext = dt.date.fromisoformat(r['extended_end']) if r.get('extended_end') else None
    hw_ext = registry.hardware_extension(s.get('model'), key)
    if hw_ext and today <= dt.date.fromisoformat(hw_ext) and (ext is None or dt.date.fromisoformat(hw_ext) > ext):
        ext = dt.date.fromisoformat(hw_ext)
    notes = []
    tested = v.get('tested_on', {}).get('releases', {}).get(key)   # real files (tools/tested_versions.py) - 1.7.4, owner: show what was tested
    sim = v.get('tested_on', {}).get('simulated', {}).get('releases', {}).get(key)   # tools/simulate_release.py
    if tested:
        notes.append(f"tested on {tested['files']} real files of PAN-OS {key} ({', '.join(f'{n} {k}' for k, n in tested['kinds'].items())})")
    elif sim and sim.get('identical'):
        notes.append(f"same results as on real PAN-OS {' / '.join(sim.get('from', {}))} files when run as {key} ({sim['identical']} files)")
    if key in sup['full']:
        source_kind = str(getattr(ctx.source, 'kind', '')).lower()
        family = 'tech support file' if 'tech support' in source_kind else 'stats dump' if 'stats dump' in source_kind else 'configuration export' if source_kind in ('saved configuration','configuration export','configuration xml') else source_kind
        confirmed = bool(tested and tested.get('kinds', {}).get(family))
        level, st = ('tested for this input family (recorded fixtures)', 'ok') if confirmed else ('compatibility unverified for this input family', 'unknown')
    elif key in sup.get('full_pending_fixtures', []):
        level, st = 'supported - not yet tested on real tech support files', 'info'
    else:
        level, st = 'within supported major range; no recorded fixtures for this release', 'unknown'
    if eol and today > eol:
        end = ext if ext and today <= ext else None
        notes.append(f"vendor standard support ended {eol}" + (f"; extended support until {end}" if end else '; END OF LIFE - no more security fixes'))
        if end and hw_ext and end.isoformat() == hw_ext:
            notes.append(f"exact-model hardware extension for {s.get('model')} / PAN-OS {key}; customer support entitlement remains separate")
        st = 'bad' if not end else ('warn' if st == 'ok' else st)
    elif eol and (eol - today).days <= v.get('eol_warn_days', 180):
        notes.append(f"vendor support ends {eol} ({(eol - today).days} days) - plan the upgrade")
        st = 'warn' if st == 'ok' else st
    elif eol:
        notes.append(f"vendor support until {eol}")
    if sw and cfg_ver and _train(cfg_ver) and _train(cfg_ver) != t:
        notes.append(f"configuration file version {cfg_ver} differs from the running software {sw} (config from another release?)")
        st = 'warn' if st == 'ok' else st
    return [result('system.version_support', 'system', title, st, f"PAN-OS {sw or cfg_ver} ({basis}) - {level}" + (' · ' + '; '.join(notes) if notes else ''),
                   dict(sw_version=sw, config_version=cfg_ver, release=key, level=level, eol=r.get('eol'), extended_end=ext.isoformat() if ext else None,
                        general_extended_end=r.get('extended_end'), hardware_extension_end=hw_ext,
                        matrix_version=v['version'], tested_files=(tested or {}).get('files', 0), tested_majors=v.get('tested_on', {}).get('majors', {}), version_scope=version_scope),
                   'Upgrade to a supported PAN-OS release (Palo Alto preferred release for the model).' if st == 'bad' else '')]


def _cert_date(v):
    for f in ('%b %d %H:%M:%S %Y GMT', '%b %d %H:%M:%S %Y %Z', '%b %d %H:%M:%S %Y'):
        try:
            return dt.datetime.strptime(' '.join((v or '').split()), f)
        except ValueError:
            pass
    return None


def _cert_uses(cfg):
    """{certificate name: references} counting only real certificate references (1.9.0 - a GlobalProtect gateway host name equal to a
    certificate name is no use): an SSL/TLS service profile or certificate profile that is itself referenced, and elements whose tag names a
    certificate (local / forward-trust / root CA ...). A certificate only a dangling profile names is unused."""
    parent = {c: p for p in cfg.iter() for c in p}
    refd = lambda tag: {(e.text or '').strip() for e in cfg.iter(tag) if (e.text or '').strip()}
    used_tls, used_cp = refd('ssl-tls-service-profile'), refd('certificate-profile')
    out = {}
    add = lambda n: out.__setitem__(n, out.get(n, 0) + 1)
    for e in cfg.iterfind('.//ssl-tls-service-profile/entry'):
        if e.get('name') in used_tls and (e.findtext('certificate') or '').strip():
            add(e.findtext('certificate').strip())
    for e in cfg.iterfind('.//certificate-profile/entry'):
        if e.get('name') in used_cp:
            for ca in e.iterfind('CA/entry'):
                add(ca.get('name'))
    certish = lambda t: 'cert' in t.lower() or 'root-ca' in t.lower()
    for x in cfg.iter():
        v = (x.text or '').strip()
        if not v or v in ('yes', 'no') or x.tag in ('ssl-tls-service-profile', 'certificate-profile') or len(v) > 200:
            continue
        p = parent.get(x)
        if p is not None and p.tag == 'entry' and parent.get(p) is not None and parent[p].tag in ('ssl-tls-service-profile', 'certificate'):
            continue   # the profile's own certificate field (counted above when the profile is used) / a certificate's own fields
        if certish(x.tag) or (x.tag in ('member', 'name') and p is not None and certish(p.tag)):
            add(v)
    return out


def certificates(ctx):
    """system.certificates (1.9.0, from the folded-in running-config audit): the certificates stored in the configuration with their expiry on
    the firewall clock and whether anything refers to them (an expired one nothing uses is clean-up, not a fault), and the management web
    interface certificate - from its SSL/TLS service profile when one is set, else the factory certificate, which only a live connection
    shows (mgmt_tls_cert); a tech support file does not hold it."""
    cfg = ctx.config()
    now = parse.fw_now(ctx.try_get('system', {}) or {}, required=False)
    texts = _cert_uses(cfg)
    certs = list(cfg.iterfind('shared/certificate/entry')) + list(cfg.iterfind('devices/entry/vsys/entry/certificate/entry'))
    prof = (cfg.findtext('devices/entry/deviceconfig/system/ssl-tls-service-profile') or '').strip()
    mgmt_cert = next((e.findtext('certificate') for e in cfg.iterfind('.//ssl-tls-service-profile/entry') if e.get('name') == prof), '') if prof else ''
    rows = []
    for c in certs:
        d = _cert_date(c.findtext('not-valid-after'))
        days = (d - now).days if d and now else None
        rows.append(dict(name=c.get('name'), subject=(c.findtext('common-name') or '').strip(), expires=(c.findtext('not-valid-after') or '').strip(), days=days,
                         used=bool(texts.get(c.get('name'))), ca=(c.findtext('ca') or 'no') == 'yes', mgmt=c.get('name') == mgmt_cert))
    live = ctx.try_get('mgmt_tls_cert') if not mgmt_cert else None
    if live:
        d = _cert_date(live.get('not_after'))
        rows.append(dict(name='(management web interface)', subject=live.get('subject', ''), expires=live.get('not_after', ''), days=(d - now).days if d and now else None,
                         used=True, ca=False, mgmt=True, self_signed=live.get('self_signed'), basis=live.get('basis')))
    used = [r for r in rows if r['used'] and r['days'] is not None]
    bad = [r for r in used if r['days'] < 0]
    soon = [r for r in used if 0 <= r['days'] <= ctx.options['config_cert_warn_days']]
    stale = [r for r in rows if not r['used'] and r['days'] is not None and r['days'] < 0]
    say = lambda r: f"{r['name']}{' (' + r['subject'] + ')' if r['subject'] and r['subject'] != r['name'] else ''} {'expired ' + str(-r['days']) + ' days ago' if r['days'] < 0 else 'expires in ' + str(r['days']) + ' days'}{' - management web interface' if r['mgmt'] else ''}"
    mg = ('management web interface: certificate ' + mgmt_cert + ' (SSL/TLS service profile ' + prof + ')') if mgmt_cert else \
        (f"management web interface: factory certificate, {'expires ' + live['not_after'] + (' (self-signed)' if live.get('self_signed') else '') if live else 'not in this input (a tech support file does not hold it - open the web interface and look at its certificate)'}")
    unresolved = [r['name'] for r in rows if r['days'] is None]
    st = 'bad' if bad else 'warn' if soon else 'unknown' if unresolved else 'ok' if rows else 'info'
    clock = '' if (ctx.try_get('system', {}) or {}).get('time') else ' · capture clock unavailable; expiry remaining lifetime unverified'
    return [result('system.certificates', 'system', 'Certificates in the configuration and the management web certificate', st,
                   (f"EXPIRED and in use: {'; '.join(say(r) for r in bad)}; " if bad else '') + (f"expiring: {'; '.join(say(r) for r in soon)}; " if soon else '')
                   + f"{len(certs)} certificate(s) in the configuration" + (f"; expired but unused (clean-up): {', '.join(r['name'] for r in stale)}" if stale else '')
                   + f"; {mg}" + clock,
                   {'certificates': rows, 'management_profile': prof, 'management_certificate': mgmt_cert,'unresolved_lifetimes':unresolved},
                   'Renew or replace the certificates before they expire (Device > Certificate Management > Certificates); after a management certificate '
                   'changes, API clients that pin it must be updated.' if bad or soon else '')]


# cloud services that authenticate the firewall with its device certificate (PAN-OS admin guide, device certificate; 19 Oct 2026, PH-205)
DEVCERT_LICENCES = ('Strata Logging Service', 'Advanced Threat Prevention', 'Advanced URL Filtering', 'Advanced DNS Security', 'DNS Security',
                    'Advanced WildFire', 'Enterprise DLP', 'SaaS Security Inline', 'Enterprise IoT / Device Security')


def device_certificate(ctx):
    """Report captured validity and lifetime separately; a renewal outcome needs evidence."""
    d = ctx.get('device_cert')
    secs = d.get('seconds-to-expire')
    try:
        na = parse.pan_time(d.get('not_valid_after') or '')
    except (ValueError, TypeError, OverflowError):
        na = None
    if secs in (None, ''):     # offline sources may give only the expiry date: count from the firewall clock of the input
        capture = parse.fw_now(ctx.try_get('system', {}) or {}, required=False)
        secs = (na - capture).total_seconds() if na and capture else None
    try:
        days = int(float(secs)) // 86400 if secs not in (None, '') and not isinstance(secs, bool) else None
    except (ValueError, TypeError, OverflowError):
        days = None
    validity = (d.get('validity') or '').strip().lower()
    valid = validity == 'valid'
    o = ctx.options
    renew = na - dt.timedelta(days=o['cert_warn_days']) if na else None
    st = 'bad' if validity in ('invalid', 'expired', 'not valid') or (days is not None and days < o['cert_bad_days']) else 'unknown' if days is None or not valid \
        else 'warn' if days < o['cert_warn_days'] else 'ok'
    deps = held(DEVCERT_LICENCES, _valid(ctx))
    when = (f" · automatic renewal attempt from {renew:%Y-%m-%d}" if renew and st == 'ok' else
            f" · inside the renewal warning window from {renew:%Y-%m-%d}; renewal outcome unverified" if renew and st in ('warn', 'bad') and valid else '')
    summary = (f"{d.get('validity') or 'unknown'} · expires {d.get('not_valid_after', '?')} ({days if days is not None else '?'} days){when} · last fetched {d.get('timestamp', '?')}"
               + (f" · recorded dependent subscriptions: {', '.join(deps)}" if deps else ''))
    adv = None if st in ('ok', 'unknown') else {
        'steps': ['Device > Setup > Management > Device Certificate > Get certificate - it needs a one-time password from the Customer Support Portal '
                  '(Device Certificates > Generate OTP).',
                  'The firewall must reach Palo Alto over its service route (Palo Alto Networks services) and resolve its servers - the renewal fails otherwise.'],
        'verify': ['show device-certificate status  (Valid, a new Not valid after date, Last fetched status: success)']}
    return [result('system.device_certificate', 'system', 'Device certificate (authenticates the firewall to Palo Alto cloud services)', st, summary,
                   {**d, 'renewal_from': f"{renew:%Y-%m-%d}" if renew else '', 'days_left': days, 'cloud_licences_depending': deps},
                   '' if st in ('ok', 'unknown') else 'Review and, if needed, fetch or renew the device certificate (Device > Setup > Management > Device Certificate); the firewall must reach '
                   'Palo Alto over its service route, and cloud services stop authenticating when it expires.', adv)]


def cloud_clients(ctx):
    clients = ctx.get('ctd')
    if not clients:
        return [result('cloud.clients', 'cloud', 'Cloud security clients', 'info', 'the firewall lists no ctd-agent security clients')]
    up, grace, lic = _uptime(ctx), ctx.options['startup_grace_min'] * 60, _valid(ctx)
    if _passive(ctx):
        return [result('cloud.clients', 'cloud', 'Cloud security clients', 'info', 'passive HA peer - cloud services connect on the active peer',
                       {'ha': ctx.try_get('ha', {})})]
    out = []
    for c in clients:
        host = c['server'].split(':')[0]
        svc = registry.by_ctd_client(c['name']) or registry.classify(host)[0] or {'name': c['name'], 'licences': []}
        reg = registry.region(host, svc)
        connected = c['connection'].lower() == 'connected'
        err = c['last_error'].strip().strip('<>').lower() not in ('', 'nil', 'none')
        ready = any(re.fullmatch(r'ready(?:\s*\(\d+\))?', c.get(k, '').strip(), re.I) for k in ('state', 'pool_state'))
        # 'last err' is HISTORICAL: a transport error a connected, Ready client has recovered from is not a fault (17 Oct 2026: ADNS logged a
        # read timeout on an established stream). Authentication / permission / certificate / tenant errors stay a finding. 1.9.6 (PH-214, hub
        # lesson 19 Oct 2026: 'code = Aborted desc = stream closed' on a connected, Ready client - a routine stream recycle - turned the client
        # WARNING and its licence DEGRADED in the benchmark): Aborted / stream closed are transient too.
        transient = bool(re.search(r'code = (Unavailable|Canceled|DeadlineExceeded|Internal|Aborted)|stream (timeout|closed)|timed out|connection reset|EOF|broken pipe',
                                   c['last_error'], re.I)) \
            and not re.search(r'Unauthenticated|PermissionDenied|certificate|x509|tid', c['last_error'], re.I)
        if connected and ready and err and transient:
            err = False
            c = {**c, 'recovered_from': c['last_error']}
        badcert = 'false' in (c['cert_valid'].lower(), c['key_valid'].lower())
        # healthy = connected AND no gRPC error AND certificate / key valid ("connected" with a 502 / RST_STREAM error is not healthy)
        complete = ready and all(c.get(k, '').lower() == 'true' for k in ('cert_valid', 'key_valid'))
        st = ('warn' if err or badcert else 'ok' if complete else 'unknown') if connected else ('warn' if up is not None and up < grace else 'bad') if c['connection'].lower() == 'disconnected' else 'unknown'
        hl = held(svc.get('licences', []), lic)
        summary = f"{c['name']} -> {c['server']} ({reg}) · {c['connection'] or 'unknown'}"
        if st == 'unknown':
            summary += ' · connection/readiness/certificate evidence incomplete; only the recorded fields are established'
        if not connected:
            summary += (' · still starting after the restart' if st == 'warn' else '') + \
                (f" · last error: {redact_text(c['last_error'])[:140]}" if c['last_error'] else '') + (f" · last retry {c['last_retry'][:19]}" if c['last_retry'] else '')
        if connected and (err or badcert):
            summary += ' · connected but ' + ('certificate / key not valid' if badcert else f"last error: {redact_text(c['last_error'])[:120]}")
        elif c.get('recovered_from'):
            summary += f" · recovered from a transient error ({redact_text(c['recovered_from'])[:80]})"
        if hl:
            summary += f" · licensed: {', '.join(sorted({re.split(r'[(]| or ', n)[0].strip() for n in hl}))}"
        if svc.get('transport'):
            summary += ' · documented shared transport; this connection does not establish operation of each licensed feature'
        adv = None
        if st != 'ok' and re.search(r'pending tid', c['last_error'], re.I):
            serial = (ctx.try_get('system', {}) or {}).get('serial', '<serial>')
            adv = {'steps': ['The captured error says "pending tid request". Verify the firewall tenant association and current client state; '
                             'this record does not establish the onboarding cause or feature outcome.',
                             f"If it persists, include the recorded error and serial {serial} in a Palo Alto support case."],
                   'verify': ['show ctd-agent status security-client  (compare the current state and last error)']}
        out.append(result(f"cloud.client.{c['name']}", 'cloud', f"{short(svc['name'])} - cloud connection ({c['name']})", st, summary, {**c, 'region': reg},
                          ('Review the recorded disconnection and current DNS, routing, policy and device-certificate evidence; '
                           'the cause is not established by this record.') if c['connection'].lower() == 'disconnected' else '', adv))
    return out


def wildfire(ctx):
    w = ctx.get('wildfire')
    if not w.get('server'):
        return [result('cloud.wildfire', 'cloud', 'WildFire public cloud', 'unknown', 'no WildFire status returned', w)]
    _, reg = registry.classify(w['server'])
    registered, connection = w.get('registered', ''), w.get('connection', '')
    connected = registered == 'yes' and connection == 'enabled'
    counters = ('files_failed', 'session_upload_failed', 'queries_failed', 'queries_timed_out', 'uploads_timed_out')
    known = {k:w.get(k) for k in counters if isinstance(w.get(k), int) and not isinstance(w.get(k), bool) and w[k] >= 0}
    missing = [k for k in (*counters, 'files_forwarded') if not isinstance(w.get(k), int) or isinstance(w.get(k), bool) or w[k] < 0]
    failed = sum(known.values())
    st = ('warn' if failed else 'unknown' if missing else 'ok') if connected else 'bad' if registered == 'no' or connection == 'disabled' else 'unknown'
    stats = ''
    ws = ctx.try_get('wildfire_stats') or {}
    if ws.get('present'):
        initiated, succeeded = ws.get('uploads_initiated'), ws.get('uploads_succeeded')
        if initiated is not None and succeeded is not None:
            stats = f" · statistics since restart: {_n(initiated, 'upload')} started, {succeeded:,} succeeded"
            if connected and initiated >= 10 and succeeded == 0:
                st = 'warn'
                stats += ' - no upload succeeded in this captured counter'
        else:
            stats = ' · upload statistics incomplete; missing counters unavailable'
        errors = ws.get('conn_fail_pub')
        if errors is not None:
            stats += f" · {_n(errors, 'public-cloud connection error')} since restart; current growth unverified"
        w = {**w, 'statistics_since_restart': {k:v for k,v in ws.items() if k != 'present'}}
    forwarded = str(w['files_forwarded']) if 'files_forwarded' not in missing else 'unavailable'
    failure_text = str(failed) if not any(k in missing for k in counters) else 'unavailable (partial observed total ' + str(failed) + ')'
    summary = (f"{w['server']} ({reg}) · registered {registered or 'unknown'} · connection {connection or 'unknown'}"
               f" · files forwarded {forwarded}; failed / timed out {failure_text}" + stats)
    return [result('cloud.wildfire', 'cloud', 'WildFire public cloud', st, summary,
                   {**w, 'unavailable_counters':missing, 'registration_connection_passed':connected},
                   'Review the recorded registration/connection or counter warning against current WildFire status; cause and file-analysis outcomes remain unverified.' if st in ('bad','warn') else '')]


def url_cloud(ctx):
    u = ctx.get('url_cloud')
    if not u:
        return [result('cloud.url', 'cloud', 'PAN-DB URL filtering cloud', 'info', 'no URL cloud status recorded; licence and service state unverified')]
    _, reg = registry.classify(u.get('current-cloud-server', ''))
    connection, database = u.get('cloud-connection', '').lower(), u.get('url-database-status', '').lower()
    ok = connection == 'connected' and database == 'good'
    st = 'ok' if ok else 'bad' if connection in ('disconnected', 'not connected') or database in ('bad', 'invalid', 'failed') else 'unknown'
    return [result('cloud.url', 'cloud', 'PAN-DB URL filtering cloud', st,
                   f"{u.get('current-cloud-server', '?')} ({reg}) · {u.get('cloud-connection', '?')} · database {u.get('url-database-status', '?')} "
                   f"version {u.get('url-database-version-device', '?')} (cloud {u.get('url-database-version-cloud', '?')})", u,
                   'Review the recorded failure and current URL-cloud, DNS and policy evidence; the cause is unverified.' if st == 'bad' else '')]


def enhanced_app_logging(ctx):
    """logging.enhanced_app_logging (1.8.1, firewall-fix lesson 18 Oct 2026): enhanced application logging sends application data to the
    Strata Logging Service by itself - also while log forwarding to the cloud is off (one firewall sent 7.9 GB in three days while 'show
    logging-status' said no connection and 0 forwarded for every log type). REVIEW then: wanted or not is the owner's call (Device Security,
    SaaS Security and Strata Cloud Manager use these logs). Volume per day from the traffic log of App-ID paloalto-logging-service
    (cloud_log_volume) when the input has it - with forwarding on that is all cloud logs, with it off the enhanced application logs."""
    cfg = ctx.config()
    reach = bestpractice.log_destinations(cfg)
    eal = reach['enhanced_app_logging']
    prof = sorted(p.get('name') for p in cfg.iterfind('.//log-settings/profiles/entry') if (p.findtext('enhanced-application-logging') or 'no') == 'yes')
    vol = ctx.try_get('cloud_log_volume') or {}
    v = ''
    if vol.get('days'):
        gb = vol['bytes'] / 1e9
        v = (f"{gb / vol['days']:.1f} GB a day of observed traffic to the logging service ({gb:.1f} GB in {vol['days']} day(s), {vol['sessions']:,} sessions of App-ID "
             f"paloalto-logging-service; {vol.get('basis', 'traffic log')}; accepted log delivery unverified)")
    title = 'Enhanced application logging - configuration and transmission evidence'
    ev = dict(enhanced_app_logging=eal, cloud_logging=reach['cloud'], profiles_with_enhanced_logging=prof, volume=vol or None, transmission='traffic observed; collector receipt unverified' if vol.get('bytes', 0) > 0 else 'unverified')
    pnote = f" · set on log forwarding profile(s) {', '.join(prof)}" if prof else ''
    if not eal:
        return [result('logging.enhanced_app_logging', 'logging', title, 'info', 'globally disabled in this configuration' + pnote + (f' · {v}' if v else ''), ev)]
    if not reach['cloud']:
        return [result('logging.enhanced_app_logging', 'logging', title, 'review',
                       'enhanced application logging enabled; regular cloud log forwarding disabled. Actual enhanced-log transmission and collector receipt are unverified by configuration alone' + pnote
                       + (f' · {v}' if v else ' · volume: not in this input (the traffic log of App-ID paloalto-logging-service shows it)'), ev, '',
                       # specific advice = only what names this firewall (the general steps live in advice.json - no repeats)
                       {'steps': [f"If not wanted: also untick Enable enhanced application logging on the log forwarding profile(s) "
                                  + '; '.join(f"Objects > Log Forwarding > {p}" for p in prof)] if prof else [],
                        'cli': ['set deviceconfig setting logging enhanced-application-logging enable no']})]
    return [result('logging.enhanced_app_logging', 'logging', title, 'info',
                   'enhanced application logging and regular cloud log forwarding enabled; actual transmission and collector receipt require operational evidence' + pnote + (f' · {v}' if v else ''), ev)]


def _log_type_uses(cfg):
    """Per log type whose counter can be 0: (in use?, why) from the configuration - True = the firewall generates them, False = the feature
    behind them is not configured, absent = cannot be told. 1.9.1: zero counters alone do not tell a gap from an unused feature."""
    vs = cfg.find('.//devices/entry/vsys/entry')
    if vs is None:
        return {}
    uid = [z.get('name') for z in vs.iterfind('zone/entry') if (z.findtext('enable-user-identification') or 'no') == 'yes']
    has_uid_list = cfg.find('shared/log-settings/userid/match-list/entry') is not None
    hip = vs.find('profiles/hip-profiles/entry') is not None or vs.find('hip-profiles/entry') is not None
    hip_list = cfg.find('shared/log-settings/hipmatch/match-list/entry') is not None
    out = {'auth': (any(e.findtext('disabled')!='yes' for e in vs.findall('rulebase/authentication/rules/entry')), 'authentication policy rules' if any(e.findtext('disabled')!='yes' for e in vs.findall('rulebase/authentication/rules/entry')) else 'no authentication policy rules'),
           'decryption': (any(e.findtext('disabled')!='yes' for e in vs.findall('rulebase/decryption/rules/entry')), 'decryption rules' if any(e.findtext('disabled')!='yes' for e in vs.findall('rulebase/decryption/rules/entry')) else 'no decryption rules'),
           'gtp-tunnel': (False, 'no GTP protection') if cfg.find('.//profiles/gtp/entry') is None else (None, ''),
           'sctp': (False, 'no SCTP protection') if cfg.find('.//profiles/sctp/entry') is None else (None, ''),
           'iptag': (False, 'no IP tag registration configured') if not list(cfg.iterfind('.//log-settings/profiles/entry/match-list/entry/actions/entry')) else (None, '')}
    if uid:
        out['userid'] = (True, f"User-ID on zone(s) {', '.join(uid[:4])}" + ('' if has_uid_list else ', no User-ID match list under Device > Log Settings')) if not has_uid_list else (None, '')
    else:
        out['userid'] = (False, 'User-ID not enabled on any zone')
    out['hipmatch'] = (True, 'HIP profiles, no HIP Match match list') if hip and not hip_list else (False, 'no HIP profiles') if not hip else (None, '')
    return {k: v for k, v in out.items() if v[0] is not None}


def log_forwarding(ctx):
    cols=ctx.get('logging')
    now=parse.fw_now(ctx.get('system'))
    active=[c for c in cols if c.get('active')]
    try:
        reach=bestpractice.log_destinations(ctx.config())
    except NotAvailable:
        reach=None
    paths=(reach or {}).get('used_paths',[])
    broken=[x for x in paths if x['resolution']!='resolved']
    ev=dict(collectors=cols,destinations=reach,used_paths=paths,unresolved_paths=broken,receipt='not in this input',remote_retention='not in this input')
    if not active:
        state='bad' if broken or reach and reach['cloud'] else 'info'
        summary=('Assigned forwarding paths have no resolved destination: '+', '.join(x.get('profile') or x.get('log_type','') for x in broken)) if broken else 'Cloud forwarding is configured; no active collector connection is recorded.' if reach and reach['cloud'] else 'No active cloud collector connection is recorded; configured non-cloud paths are listed separately.'
        return [result('logging.cloud_forwarding','logging','Log forwarding: configured paths and component observations',state,summary,ev,
                       'Repair the named assigned references against the intended collector design and verify receipt at that destination.' if broken else '')]
    out=[]
    for c in active:
        types=c.get('types',{})
        sent=[];old=[];conflicts=[]
        for kind,v in types.items():
            ts=parse.pan_time(v.get('forwarded'))
            if ts and ts>now:conflicts.append(kind)
            elif ts or (v.get('total') or 0)>0:sent.append(kind)
            if ts and (now-ts).total_seconds()>900:old.append(kind)
        status='review' if conflicts or old else 'ok' if sent else 'info'
        detail=dict(c,sending_observed=sent,old_sender_timestamps=old,chronology_conflicts=conflicts,
                    generation='not established by configured feature/rule presence',receipt='not in this input',remote_retention='not in this input',config_gap_only=False)
        summary=f"Collector {c.get('name') or c.get('ip')}: connection active. "
        summary+=('Sending observed for: '+', '.join(sent)+'. ') if sent else 'Per-type sending evidence is not included in this output. '
        if old:summary+='Older last-send timestamps: '+', '.join(old)+'; event generation during the interval is not established. '
        if conflicts:summary+='Sender/capture timestamp chronology needs review. '
        summary+='Collector receipt and remote retention require destination evidence.'
        out.append(result('logging.collector.'+(c.get('name') or c.get('ip') or 'unnamed'),'logging','Collector connection and observed sending',status,summary,detail))
    worst='bad' if broken else 'review' if any(r['status']=='review' for r in out) else 'ok' if all(r['status']=='ok' for r in out) else 'info'
    ev.update(active=[c.get('name') or c.get('ip') for c in active],config_gap_only=False)
    return [result('logging.cloud_forwarding','logging','Log forwarding: configured paths and component observations',worst,
                   f'{len(active)} active collector connection(s); per-type sending observations are listed separately.'+(' Assigned destination references need repair.' if broken else ''),ev)] + out


CONTENT = [   # key, title, version field, release-date field (show system info), schedule name in the config (licence: licences.json gates)
    ('applications', 'Included App-ID application content', 'app-version', 'app-release-date', 'threats'),
    ('threats', 'Threat signatures', 'threat-version', 'threat-release-date', 'threats'),
    ('antivirus', 'Antivirus', 'av-version', 'av-release-date', 'anti-virus'),
    ('wildfire', 'WildFire signatures', 'wildfire-version', 'wildfire-release-date', 'wildfire'),
    ('device_dictionary', 'Device-ID dictionary', 'device-dictionary-version', 'device-dictionary-release-date', None),
]


INTERVALS = ('real-time', 'every-min', 'every-5-mins', 'every-15-mins', 'every-30-mins', 'every-hour', 'hourly', 'daily', 'weekly', 'none')


def _schedule(cfg, name):
    if cfg is None or not name:
        return None, None
    rec = cfg.find(f'.//deviceconfig/system/update-schedule/{name}/recurring')
    iv = [c for c in rec if c.tag in INTERVALS] if rec is not None else []
    if not iv:
        return 'not scheduled', None
    return iv[0].tag, iv[0].findtext('action')


def content_updates(ctx):
    s = ctx.get('system')
    now = parse.fw_now(s,required=False)
    try:
        cfg = ctx.config()
    except Exception:   # noqa: BLE001 - schedules are optional evidence
        cfg = None
    out = []
    for key, title, vf, df, sched in CONTENT:
        if not s.get(vf) or s.get(vf) in ('0', 'unknown'):
            continue
        rel = parse.pan_time(s.get(df))
        age_h = round((now - rel).total_seconds() / 3600, 1) if rel and now else None
        warn_h, bad_h = ctx.options['content_age_h'].get(key,ctx.options['content_age_h']['threats'])
        every, action = _schedule(cfg, sched)
        freshness = 'not recorded' if not s.get(df) else 'invalid date' if rel is None else 'capture clock unavailable' if now is None else 'chronology conflict' if age_h < 0 else 'stale' if age_h > bad_h else 'old' if age_h > warn_h else 'current'
        st = 'unknown' if freshness in ('not recorded','invalid date','chronology conflict','capture clock unavailable') else 'ok'
        if freshness == 'stale':
            st = 'bad'
        elif freshness == 'old':
            st = 'warn'
        notes = []
        if every in ('not scheduled', 'none'):
            st, notes = ('warn' if st == 'ok' else st), notes + ['no automatic update schedule']
        if action and 'install' not in action:
            st, notes = ('warn' if st == 'ok' else st), notes + [f'schedule action "{action}" does not install']
        age = f'{age_h:.0f} h' if age_h is not None and age_h < 72 else f'{age_h / 24:.1f} days' if age_h is not None else 'unknown age'
        schedule_node=cfg.find(f'.//deviceconfig/system/update-schedule/{sched}') if cfg is not None and sched else None
        policy_fields={e.tag:(e.text or '').strip() for e in schedule_node.iter() if not len(e)} if schedule_node is not None else {}
        baseline=(ctx.options.get('site_policy') or {}).get('content_update_policy',{})
        step = (f"Configure automatic download-and-install for {title} under Device > Dynamic Updates."
                if every in ('not scheduled', 'none') else
                f"Change the {title} schedule action to download-and-install under Device > Dynamic Updates."
                if action and 'install' not in action else
                f"Review the latest {title} download and install jobs under Device > Dynamic Updates; update the installed content.")
        out.append(result(f'content.{key}', 'content', f'{title} - version and age', st,
                          f"{s.get(vf)} released {s.get(df, '?')} ({age} ago) · schedule {every or 'n/a'}" + (f" ({action})" if action else '')
                          + (' · ' + '; '.join(notes) if notes else ''),
                          dict(version=s.get(vf), released=s.get(df), age_hours=age_h, freshness=freshness,warn_after_h=warn_h, bad_after_h=bad_h, schedule=every, action=action,
                               schedule_settings=policy_fields,selected_update_policy=baseline or 'No site update policy supplied; captured delays are inventory.',freshness_baseline='FirewallVitals configured age thresholds',included_capability=key=='applications'),
                          '' if st in ('ok', 'info') else f'Check Device > Dynamic Updates for {title}: schedule, last download / install result, and that '
                          'App-ID paloalto-updates is allowed for the firewall\'s own traffic.',
                          {'steps': [step]} if st in ('bad', 'warn') else None))
    u = ctx.try_get('url_cloud', {}) or {}
    last_raw = u.get('url-database-last-update-time')
    last = parse.pan_time(last_raw)
    if last_raw:
        age_h = round((now - last).total_seconds() / 3600, 1) if last and now else None
        warn_h, bad_h = ctx.options['content_age_h']['url']
        st = 'review' if age_h is None or age_h < 0 else 'bad' if age_h > bad_h else 'warn' if age_h > warn_h else 'ok'
        out.append(result('content.url', 'content', 'URL filtering database - last update', st,
                          f"{u.get('url-database-version-device', '?')} updated {last_raw}"
                          + (f" ({age_h:.1f} h ago)" if age_h is not None and age_h >= 0 else '; check the recorded timestamp against the capture clock'),
                          dict(updated=last_raw, age_hours=age_h)))
    else:
        def database_version(value):
            match = re.match(r'^\s*(\d+(?:[.-]\d+)*)(?:\s|$)', str(value or ''))
            version = match.group(1) if match else None
            return version if version and any(ch in '123456789' for ch in version) else None
        device_version = database_version(u.get('url-database-version-device'))
        cloud_raw = str(u.get('url-database-version-cloud') or '')
        cloud_version = database_version(cloud_raw)
        cloud_time = re.search(r'last update time\s+([^()]+)', cloud_raw, re.I)
        if device_version or cloud_version:
            matched = device_version == cloud_version if device_version and cloud_version else None
            good = str(u.get('url-database-status') or '').strip().lower() == 'good'
            connected = str(u.get('cloud-connection') or '').strip().lower() == 'connected'
            state = 'ok' if matched and good and connected else 'warn' if matched is False else 'review'
            out.append(result('content.url', 'content', 'URL filtering database - recorded version comparison', state,
                              f"device {device_version or 'not recorded'}; cloud {cloud_version or 'not recorded'}; "
                              + ('versions match' if matched else 'versions differ' if matched is False else 'version comparison not available')
                              + f"; database status {u.get('url-database-status') or 'not recorded'}; cloud connection {u.get('cloud-connection') or 'not recorded'}",
                              dict(device_version=device_version, cloud_version=cloud_version, versions_match=matched,
                                   database_status=u.get('url-database-status'), cloud_connection=u.get('cloud-connection'),
                                   cloud_updated=cloud_time.group(1).strip() if cloud_time else None,
                                   device_updated=None, basis='captured device/cloud version comparison; cloud timestamp is not local installation time')))
    return out


def update_jobs(ctx):
    now = parse.fw_now(ctx.get('system'),required=False)
    window = dt.timedelta(hours=ctx.options['job_window_h'])
    unique=[];seen=set()
    for j in ctx.get('jobs'):
        identity=tuple((k,str(j.get(k,''))) for k in ('id','tenq','type','status','result','tfin'))
        if identity not in seen:unique.append(j);seen.add(identity)
    invalid=[j for j in unique if now is None or not parse.pan_time(j.get('tenq')) or parse.pan_time(j.get('tenq'))>now]
    recent = [j for j in unique if now is not None and parse.pan_time(j.get('tenq')) and now-window <= parse.pan_time(j.get('tenq')) <= now]
    content = [j for j in recent if j.get('type') in ('Downld', 'Install', 'WildFire', 'Content', 'AV', 'Threats', 'URL', 'Antivirus')
               or 'auto update' in (j.get('user') or '').lower()]
    def stage(j):
        state=(j.get('status') or '').upper();outcome=(j.get('result') or '').upper()
        if state in ('PEND','PENDING','QUEUED'):return 'pending'
        if state in ('ACT','RUN','RUNNING'):return 'running'
        if state in ('FIN','DONE','COMPLETED'):
            return 'success' if outcome=='OK' else 'failed' if outcome in ('FAIL','FAILED','ERROR') else 'unknown'
        return 'unknown'
    failed = [j for j in content if stage(j)=='failed']
    by_type = {}
    for j in content:
        k = j.get('type') or '?'
        by_type.setdefault(k, {'ok':0,'failed':0,'pending':0,'running':0,'unknown':0})
        by_type[k]['ok' if stage(j)=='success' else stage(j)] += 1
    states={}
    for j in content:states.setdefault((j.get('id'),j.get('tenq')),set()).add((j.get('status'),j.get('result')))
    conflicts=[key[0] for key,values in states.items() if key[0] and len(values)>1]
    st = 'bad' if len(failed) >= 3 else 'warn' if failed else 'unknown' if invalid or conflicts else 'ok' if content and all(stage(j)=='success' for j in content) else 'info'
    return [result('content.update_jobs', 'content', f"Update download / install jobs (last {ctx.options['job_window_h']} h)", st,
                   (', '.join(f"{k}: {v['ok']} completed successfully, {v['failed']} failed, {v['pending']} pending, {v['running']} running, {v['unknown']} unresolved" for k, v in sorted(by_type.items())) or 'no update jobs with a valid time in the selected window'),
                   {'stages':by_type,'time_conflicts':len(invalid),'conflicting_job_ids':sorted(set(conflicts)),'jobs':[dict(id=j.get('id'),type=j.get('type'),queued=j.get('tenq'),status=j.get('status'),result=j.get('result'),stage=stage(j)) for j in unique],
                    'failed': [dict(id=j.get('id'), type=j.get('type'), queued=j.get('tenq'), result=j.get('result'), details=j.get('details',[])[:4])
                               for j in failed[:8]], 'jobs_seen': len(content)},
                   'Open the failed jobs (Tasks / show jobs id <n>) - failed downloads usually mean the update servers are blocked or unreachable.'
                   if failed else '')]


def licences(ctx):
    lic = ctx.get('licences')
    if not lic:
        return [result('licences.expiry', 'licences', 'Licences', 'unknown', 'no licences returned')]
    today = registry.licence_capture_day(ctx.get('system'))
    if today is None:
        raise NotAvailable('captured firewall clock for licence expiry')
    support = _support_valid(lic, today)
    rows, worst_st = [], 'ok'
    for l in lic:
        d = l.get('expires_date')
        end = registry.licence_date(l)
        left = (end - today).days if end else None
        st = 'unknown' if registry.licence_term(l, today) == 'unknown' else 'bad' if (l.get('expired') or '').lower() == 'yes' or (left is not None and left <= ctx.options['licence_bad_days']) \
            else 'warn' if left is not None and left <= ctx.options['licence_warn_days'] else 'ok'
        note = ''
        f = registry.licence_feature(l) or {}
        upper = _included_in(f, lic, today) if f else None
        if st != 'ok' and f.get('kind') == 'warranty' and support:
            st, note = 'info', f'replaced by the support contract ({support})'
        elif st != 'ok' and upper:   # 1.8.0: e.g. an expired PAN-DB row next to a valid Advanced URL Filtering
            st, note = 'info', f"included in {upper['name']} (valid) - the lower-tier row is a leftover"
        rows.append(dict(feature=l.get('feature'), expires=l.get('expires'), days_left=left, status=st, **({'note': note} if note else {})))
        worst_st = min(worst_st, st, key={'bad': 0, 'warn': 1, 'unknown':2, 'ok': 3, 'info': 3}.get)
    soon = [r for r in rows if r['status'] in ('bad', 'warn')]
    # the next expiry is the next one STILL AHEAD (1.9.3: an expired warranty replaced by the support contract read "next expiry Software
    # warranty in -593 days"); expired rows that do not count (replaced / included) are named apart
    nxt = min((r for r in rows if r['days_left'] is not None and r['days_left'] >= 0), key=lambda r: r['days_left'], default=None)
    excused = [r for r in rows if r['status'] == 'info' and r['days_left'] is not None and r['days_left'] < 0]
    gone = (f" · {len(excused)} expired {'row' if len(excused) == 1 else 'rows'} not counted: "
            + '; '.join(f"{r['feature']} - {r['note']}" for r in excused)) if excused else ''
    return [result('licences.expiry', 'licences', 'Licences - expiry', worst_st,
                   (f"{len(soon)} expiring or expired: " + ', '.join(f"{r['feature']} ({r['days_left']} d)" for r in soon)) if soon
                   else (f"{len(rows)} licences, next expiry {nxt['feature']} in {nxt['days_left']} days" if nxt else f"{len(rows)} licences") + gone,
                   {'licences': rows, 'expiry_boundary':'00:00 GMT following the recorded expiry date', 'clock_basis':getattr(today,'basis','captured date')}, 'Renew the affected subscription before expiry. Cloud access and updates depend on the product; installed content and included functions have separate expiry behaviour.' if soon else '')]


def _support_valid(lic, today):
    """Name of a valid support entitlement (Premium / Standard / Partner support), or ''."""
    for l in lic:
        f = registry.licence_feature(l) or {}
        d = l.get('expires_date')
        if f.get('kind') == 'support' and not f.get('candidate') and registry.licence_term(l, today) == 'valid':
            return l.get('feature')
    return ''


def _addresses(cfg):
    out = {}
    for e in cfg.iterfind('.//address/entry'):
        v = e.findtext('ip-netmask') or ''
        if v:
            out[e.get('name')] = v.split('/')[0]
    return out


OWN_INTERNAL = '127.168.0.0/16'   # documented: traffic the firewall sends out of a data interface can start from 127.168.0.0/16 (then NAT)


def service_route_ips(cfg):
    ips = set()
    for a in cfg.iterfind('.//deviceconfig/system/route/service/entry/source/address'):
        ips.add((a.text or '').split('/')[0])
    return sorted(i for i in ips if i)


def _app_groups(cfg):
    """Application groups (vsys + shared) -> their applications, nested groups expanded; application filters stay by name."""
    raw = {g.get('name'): [x.text for x in g.iterfind('members/member')] for g in cfg.iterfind('.//application-group/entry')}

    def flat(n, seen=()):
        if n in seen:
            return set()
        return set().union(*[flat(x, seen + (n,)) if x in raw else {x} for x in raw.get(n, [])]) if n in raw else {n}
    return {n: flat(n) for n in raw}


def _own_rules(cfg, ips, internet=None):
    """Enabled allow rules for the firewall's own traffic: source = a service-route address (or 127.168.0.0/16) and - when the internet
    zones are known - a destination zone towards the internet (a rule to internal zones never carries cloud traffic). Applications are
    returned with application groups expanded."""
    names = {e.get('name'):e.findtext('ip-netmask') for e in cfg.iterfind('.//address/entry') if e.findtext('ip-netmask')}
    groups = _app_groups(cfg)
    def exact(value):
        if value == OWN_INTERNAL:
            return True  # documented PAN-generated source range, kept as a separate exception
        try:
            network = ipaddress.ip_network(value, strict=False)
            return network.prefixlen == network.max_prefixlen and any(network.network_address == ipaddress.ip_address(ip) for ip in ips)
        except ValueError:
            return False
    for r in cfg.iterfind('.//rulebase/security/rules/entry'):
        if r.findtext('action') != 'allow' or r.findtext('disabled') == 'yes' or r.findtext('negate-source') == 'yes':
            continue
        to = {m.text for m in r.iterfind('to/member')}
        if internet and 'any' not in to and not to & internet:
            continue
        srcs = [names.get(m.text, m.text or '') for m in r.iterfind('source/member')]
        if srcs and all(exact(s) for s in srcs):
            yield r.get('name'), sorted(set().union(*[groups.get(m.text, {m.text}) for m in r.iterfind('application/member')]))


def own_traffic(ctx):
    title = 'Firewall own traffic blocked by its policy (cloud services, updates, revocation checks)'
    if ctx.own_denied is None:
        return [result('policy.own_traffic', 'policy', title, 'info', 'not checked - needs traffic logs (live read-only API with --logs, or a platform log store)')]
    cfg = ctx.config()
    ips = service_route_ips(cfg)
    if not ips:
        return [result('policy.own_traffic', 'policy', title, 'info', 'no dataplane service routes configured - the firewall uses its management port')]
    hours = ctx.options['own_traffic_hours']
    since = parse.fw_now(ctx.get('system')) - dt.timedelta(hours=hours)
    rows = ctx.own_denied(ips, since)
    rules = list(_own_rules(cfg, ips, bestpractice.internet_facing_zones(cfg, ctx.options.get('internet_zones'))))
    if not rows:
        return [result('policy.own_traffic', 'policy', title, 'ok', f'nothing from {", ".join(ips)} was blocked in the last {hours} h',
                       {'service_route_ips': ips, 'allow_rules': [dict(rule=n, apps=a) for n, a in rules]})]
    hosts = [h for h, _ in registry.revocation_hosts()]
    for c in ctx.try_get('ctd', []) or []:
        hosts.append(c['server'].split(':')[0])
    names = registry.resolve(sorted(set(h for h in hosts if h)))
    ca = dict(registry.revocation_hosts())
    groups = []
    for r in rows:
        host = names.get(r['dst'], '')
        purpose = f"certificate revocation check ({ca.get(host)})" if host in ca else short((registry.classify(host)[0] or {}).get('name', '')) if host else ''
        groups.append({**r, 'host': host, 'purpose': purpose})
    allowed = {a for _, apps in rules for a in apps}
    missing = sorted({g['app'] for g in groups if g['app'] and g['app'] not in allowed and g['app'] not in ('incomplete', 'unknown-tcp')})
    total = sum(g['sessions'] for g in groups)
    summary = f"{total:,} sessions from the firewall itself blocked in {hours} h: " + '; '.join(
        f"{g['app']} to {g['host'] or g['dst']}:{g['port']}{' (' + g['purpose'] + ')' if g['purpose'] else ''} by '{g['rule']}' x{g['sessions']:,}"
        for g in sorted(groups, key=lambda g: -g['sessions'])[:6])
    fix = (f"Add App-ID(s) {', '.join(missing)} to " + (', '.join(f"'{n}'" for n, _ in rules) or 'the rule that allows the firewall\'s own traffic')
           + f" (source {', '.join(ips)}). " if missing else '') + OWN_FIX
    now = parse.fw_now(ctx.get('system'))
    latest = max((parse.pan_time(g.get('last')) for g in groups if parse.pan_time(g.get('last'))), default=None)
    recent = latest is not None and (now - latest).total_seconds() <= ctx.options.get('own_traffic_recent_min', 30) * 60
    if not recent and latest is not None:   # all drops are older than the recent window: fixed (for example after a rule change)
        return [result('policy.own_traffic', 'policy', title, 'ok',
                       f"resolved - none blocked since {latest:%Y-%m-%d %H:%M} ({total:,} earlier in the last {hours} h: " + ', '.join(
                           sorted({f"{g['app']} to {g['host'] or g['dst']}" for g in groups})[:4]) + ')',
                       {'service_route_ips': ips, 'last_blocked': f'{latest:%Y-%m-%d %H:%M:%S}', 'earlier': groups[:40]})]
    return [result('policy.own_traffic', 'policy', title, 'bad', summary,
                   {'service_route_ips': ips, 'allow_rules': [dict(rule=n, apps=a) for n, a in rules], 'missing_app_ids': missing, 'blocked': groups[:40]}, fix)]


REVOCATION_APPS = ['web-browsing']   # CRL / OCSP over HTTP port 80 (the firewall classified ocsp.digicert.com as web-browsing)


def _own_traffic_advice(cfg, rules, missing, ips, internet):
    """Specific fix for missing App-IDs: extend the application group the rule already uses (modify, no new rule), else the rule;
    plus a policy-match test with the real zones and source address."""
    if not rules or not missing:
        return None
    q, apps = bestpractice.q, sorted(missing)
    groups = _app_groups(cfg)
    byname = {r.get('name'): r for r in cfg.iterfind('.//rulebase/security/rules/entry')}
    raw_of = lambda n: [m.text for m in byname[n].iterfind('application/member')] if n in byname else []
    svc_of = lambda n: [m.text for m in byname[n].iterfind('service/member')] if n in byname else []
    # the rule to extend: one that already uses an application group (modify the group, no new rule), else one with application-default
    name = next((n for n, _ in rules if any(g in groups for g in raw_of(n))), None) or \
        next((n for n, _ in rules if 'application-default' in svc_of(n)), rules[0][0])
    rule = byname.get(name)
    raw = raw_of(name)
    grp = next((g for g in raw if g in groups), None)
    if grp:
        shared = any(g.get('name') == grp for g in cfg.iterfind('.//shared/application-group/entry'))
        steps = [f"If current logs and a policy-match test confirm a required service is denied, consider adding {', '.join(apps)} to application group '{grp}' used by '{name}'; review every rule sharing that group first."]
        cli = [f"set {'shared ' if shared else ''}application-group {q(grp)} members [ {' '.join(apps)} ]"]
    else:
        steps = [f"If current logs and a policy-match test confirm a required service is denied, consider adding {', '.join(apps)} to rule '{name}' after reviewing its source, destination and service scope."]
        cli = [f"set rulebase security rules {q(name)} application [ {' '.join(apps)} ]"]
    zone_of = {i: z.get('name') for z in cfg.iterfind('.//vsys/entry/zone/entry') for i in (x.text for x in z.iterfind('network/layer3/member'))}
    routes = {s.get('name'): (s.findtext('source/interface'), (s.findtext('source/address') or '').split('/')[0])
              for s in cfg.iterfind('.//deviceconfig/system/route/service/entry')}
    src_if, ip = routes.get('paloalto-networks-services') or routes.get('data-services') or next(iter(routes.values()), (None, ips[0]))
    ips = [ip or ips[0]]
    to = [m.text for m in rule.iterfind('to/member')] if rule is not None else []
    dz = next((z for z in to if z in internet), next(iter(sorted(internet)), '<internet-zone>'))
    host = next((s['fqdns'][0] for s in registry.data()['services'] if apps[0] in s.get('app_ids', []) and s.get('fqdns')), '<cloud-host>')
    verify = [f"test security-policy-match from {q(zone_of.get(src_if, '<zone>'))} to {q(dz)} source {ips[0]} destination <IP of {host}> "
              f"protocol 6 destination-port 443 application {apps[0]}  (must return '{name}')",
              f"Monitor > Traffic: ( addr.src in {ips[0]} ) and ( action neq allow ) - must stay empty"]
    return {'steps': ['Confirm which licensed cloud features are actually required/enabled. Inspect current service-route, DNS/TLS and traffic-log evidence, then test the effective policy before changing a rule. Candidate App-ID lists do not establish a blocking cause.'] + steps,
            'verify': verify}


def own_traffic_rule(ctx):
    """Config only (works offline): does the rule for the firewall's own traffic allow what the licensed cloud services need?"""
    title = 'Rule for the firewall own traffic - App-IDs the licensed cloud services need'
    cfg = ctx.config()
    ips = service_route_ips(cfg)
    if not ips:
        return [result('policy.own_traffic_rule', 'policy', title, 'info',
                       'No explicit per-service source addresses are configured. Review the service-route settings for the selected interface and address family.',
                       {'service_routes':bestpractice.service_route_configuration(cfg)})]
    lic = _valid(ctx)
    needed = {}
    for s in registry.data()['services']:
        if s.get('transport'):
            continue
        nc = s.get('needs_config')   # used only when a setting is on (cloud logging: licensed is not enough - 1.8.0)
        if nc and not any(((e.text or '').strip() == nc['text']) if 'text' in nc else True for e in cfg.iterfind(nc['xpath'])):
            continue
        if not s.get('licences') or not lic or held(s['licences'], lic):
            for a in s.get('app_ids', []):
                needed.setdefault(a, []).append(short(s['name']))
    for a in REVOCATION_APPS:
        needed.setdefault(a, []).append("certificate revocation checks (OCSP / CRL) of the cloud services' certificate authorities")
    internet = bestpractice.internet_facing_zones(cfg, ctx.options.get('internet_zones'))
    rules = list(_own_rules(cfg, ips, internet))
    allowed = {a for _, apps in rules for a in apps}
    if not rules:
        return [result('policy.own_traffic_rule', 'policy', title, 'review',
                       f"no candidate allow rule explicitly matches the service-route address(es) {', '.join(ips)} in this limited configuration scan; service need, effective policy and actual denial are unverified",
                       {'service_route_ips': ips, 'needed': needed, 'cause': 'unverified', 'effective_policy': 'unverified'},
                       'Confirm required/enabled services, routing and current traffic logs; test the effective policy before changing an allow rule.')]
    missing = {a: why for a, why in needed.items() if 'any' not in allowed and a not in allowed}
    basis = 'licensed services' if lic else 'all known services (licences not in this source)'
    # source scope (1.8.1): an own-traffic rule whose source object carries a subnet mask covers the whole subnet, not only the firewall
    raw = {e.get('name'): (e.findtext('ip-netmask') or '').strip() for e in cfg.iterfind('.//address/entry')}
    wide = sorted({f"{x} = {raw[x]}" for r in cfg.iterfind('.//rulebase/security/rules/entry') if r.get('name') in {n for n, _ in rules}
                   for x in (mm.text for mm in r.iterfind('source/member')) if '/' in raw.get(x, '') and not raw[x].endswith(('/32', '/128'))})
    scope = f" · source scope: {', '.join(wide)} - the rule covers that whole subnet, not only the firewall" if wide else ''
    st = 'info' if not missing else 'review'
    return [result('policy.own_traffic_rule', 'policy', title, st,
                   (f"candidate rule(s) {', '.join(repr(n) for n, _ in rules)} name the listed App-IDs for {basis}; effective policy and service operation remain unverified" if not missing else
                    f"candidate rule(s) {', '.join(repr(n) for n, _ in rules)} do not explicitly name: " + '; '.join(f"{a} ({', '.join(sorted(set(w)))})" for a, w in sorted(missing.items()))
                    + ('' if ctx.own_denied is not None else " · read from the configuration - confirm in the traffic log: ("
                       + ' or '.join(f'( app eq {x} )' for x in sorted(missing)) + ") and ( action neq allow )")) + scope,
                   {'service_route_ips': ips, 'internet_zones': sorted(internet), 'allow_rules': [dict(rule=n, apps=a) for n, a in rules], 'missing': missing, 'basis': basis, 'cause': 'unverified', 'effective_policy': 'unverified', 'feature_need': 'licence alone does not establish enabled/required use'},
                   'Confirm required/enabled services and current logs; test effective policy before changing candidate rules.' if missing else '',
                   _own_traffic_advice(cfg, rules, missing, ips, internet) if missing else None)]


def regions(ctx):
    seen = []
    for c in ctx.try_get('ctd', []) or []:
        svc, reg = registry.classify(c['server'])
        seen.append((short((svc or {}).get('name', c['name'])), c['server'].split(':')[0], reg))
    w = ctx.try_get('wildfire', {}) or {}
    if w.get('server'):
        seen.append(('WildFire public cloud', w['server'], registry.classify(w['server'])[1]))
    u = ctx.try_get('url_cloud', {}) or {}
    if u.get('current-cloud-server'):
        seen.append(('PAN-DB URL filtering cloud', u['current-cloud-server'], registry.classify(u['current-cloud-server'])[1]))
    for c in ctx.try_get('logging', []) or []:
        if c['active']:
            seen.append(('Cloud log collector', f"{c['name']} ({c['ip']})", 'see the configured region below'))
    try:
        cfg = ctx.config()
    except Exception:   # noqa: BLE001
        cfg = None
    if cfg is not None:   # configured regions (also offline)
        for what, xp in (('Strata Logging Service (configured region)', './/deviceconfig/setting/logging/logging-service-forwarding/logging-service-regions'),
                         ('Device telemetry (configured region)', './/deviceconfig/system/device-telemetry/region'),
                         ('WildFire public cloud (configured server)', './/deviceconfig/setting/wildfire/public-cloud-server')):
            v = cfg.findtext(xp)
            if v:
                seen.append((what, v, registry.classify(v)[1] if '.' in v else v))
    svc = ctx.try_get('logging_service', {}) or {}
    if svc.get('region'):   # tech support file: the region of the customer's cloud logging instance
        seen.append(('Strata Logging Service (customer instance)', svc['region'], ''))
    if cfg is not None:
        mask = (cfg.findtext('.//deviceconfig/setting/ctd/cloud-dns-privacy-mask') or 'no').strip()
        seen.append(('DNS Security privacy mask', mask, 'on - source IP, user and zone are not sent with DNS lookups' if mask == 'yes'
                     else 'off - source IP, user and zone are sent with DNS Security lookups'))
    return [result('cloud.regions', 'cloud', 'Cloud regions in use (where this firewall sends data)', 'info',
                   '; '.join(f'{s}: {h}' + (f' - {r}' if r and r.lower() != h.lower() else '') for s, h, r in seen) or 'no cloud endpoints reported',
                   {'endpoints': [dict(service=s, host=h, region=r) for s, h, r in seen], 'registry_version': registry.data()['version']})]


PROFILE_TYPES = ('virus', 'spyware', 'vulnerability', 'url-filtering', 'file-blocking', 'wildfire-analysis', 'data-filtering')


def profile_usage(cfg):
    """-> (Counter profile type -> enabled allow rules using it, directly or through a profile group; number of enabled allow rules)."""
    import collections
    groups = {g.get('name'): {t for t in PROFILE_TYPES if g.find(f'{t}/member') is not None} for g in cfg.iterfind('.//profile-group/entry')}
    use, allow = collections.Counter(), 0
    for r in cfg.iterfind('.//rulebase/security/rules/entry'):
        if (r.findtext('action') or '') != 'allow' or (r.findtext('disabled') or 'no') == 'yes':
            continue
        allow += 1
        types = {t for t in PROFILE_TYPES if r.find(f'profile-setting/profiles/{t}/member') is not None}
        for g in r.iterfind('profile-setting/group/member'):
            types |= groups.get(g.text, set())
        use.update(types)
    return use, allow


ADOPT = [('virus', 'Antivirus'), ('spyware', 'Anti-spyware'), ('vulnerability', 'Vulnerability protection'), ('url-filtering', 'URL filtering'),
         ('file-blocking', 'File blocking'), ('wildfire-analysis', 'WildFire analysis'), ('data-filtering', 'Data filtering')]


def adoption(cfg):
    """Capability adoption across the enabled allow rules (professional-assessment style): share of rules that carry each security
    profile, use App-IDs, application-default service, User-ID, log at session end and log forwarding. 0-39 red, 40-79 amber, 80-100 green."""
    use, allow = profile_usage(cfg)
    rules = [r for r in cfg.iterfind('.//rulebase/security/rules/entry')
             if (r.findtext('action') or '') == 'allow' and (r.findtext('disabled') or 'no') != 'yes']
    m = lambda r, tag: [x.text for x in r.iterfind(tag + '/member')]
    rows = [(label, use[t]) for t, label in ADOPT]
    rows += [('App-ID (application not any)', sum(1 for r in rules if m(r, 'application') and 'any' not in m(r, 'application'))),
             ('Service application-default', sum(1 for r in rules if 'application-default' in m(r, 'service'))),
             ('User-ID (source user set)', sum(1 for r in rules if m(r, 'source-user') and 'any' not in m(r, 'source-user'))),
             ('Explicit log at session end', sum(1 for r in rules if r.findtext('log-end') == 'yes')),
             ('Log forwarding profile', sum(1 for r in rules if (r.findtext('log-setting') or '').strip()))]
    return {'allow_rules': allow, 'basis':'captured configuration inventory; application and licence applicability are separate', 'log_end_missing':sum(r.find('log-end') is None for r in rules), 'rows': [dict(capability=l, rules=n, pct=round(100 * n / allow) if allow else None) for l, n in rows]}


LIC_STATUS = {'component checks passed':'info', 'component fault observed':'bad', 'component warning observed':'warn', 'configuration not observed':'info', 'partly configured':'warn', 'working': 'ok', 'broken': 'bad', 'expired': 'bad', 'degraded': 'warn', 'not used': 'warn', 'entitlement': 'info', 'unknown licence': 'unknown',
              'operation unverified': 'unknown', 'prerequisite unverified': 'unknown',
              'free, used': 'info', 'free, not used': 'info', 'included': 'info',
              'use not visible': 'unknown', 'partly used': 'warn'}   # partly used (1.9.1): only some allow rules get what the licence pays for   # no paid use in the configuration, but part of it is invisible there (GlobalProtect mobile / Linux clients)   # included = a lower tier inside a valid higher one (1.8.0)


LIC_ORDER = ('broken', 'expired', 'degraded', 'partly used', 'not used')   # headline order after 'working', worst first - the same order as the detail (1.9.2)


def _n(k, word, plural=None):
    """'1 rule' / '2 rules' / '1,092 errors' (1.9.2: the summary said "1 licences")."""
    return f"{k:,} {word if k == 1 else (plural or word + 's')}"


def _included_in(f, lic, today):
    """The valid higher-tier licence row this licence is part of ('Threat Prevention' inside 'Advanced Threat Prevention'), or None. Real
    firewalls list both rows (18 Oct 2026, three firewalls); the lower row - also when it shows expired - is not separate value."""
    for l in lic:
        g = registry.licence_feature(l)
        if g and g['id'] != f['id'] and f['id'] in registry.licence_covers(g['id']) and not g.get('candidate') and registry.licence_term(l, today) == 'valid':
            return g
    return None


def ip_defense(ctx):
    status = ctx.try_get('ip_defense', {}) or {}
    available = _valid(ctx)
    if not status and (available is None or 'advanced_ip_defense' not in available.entitled):
        return []
    connection = (status.get('cloud-connection') or '').lower()
    enabled = (status.get('configurations') or '').lower()
    verdict = 'ok' if connection == 'connected' else 'bad' if enabled == 'enabled' and connection in ('disconnected', 'not connected') else 'unknown'
    return [result('cloud.ip_defense', 'cloud', 'Advanced IP Defense cloud connection', verdict,
                   'Captured cloud connection: ' + (connection or 'not available in this TSF') + '; zone-profile attachment and enforcement remain unverified.',
                   {'captured_status': status, 'configuration': enabled or 'unverified', 'enforcement': 'unverified',
                    'evidence_basis': 'show ip-defense status in supplied TSF only'})]


def _atp_inline(cfg, captured=None):
    """Record explicit settings; predefined capability/defaults need captured evidence."""
    a = bestpractice.Audit(cfg)
    a.captured_profiles = captured or {}
    a.coverage_unknown, a.coverage_hits = {}, {}
    notes, steps = [], []
    for n, p in a.in_use('spyware').items():
        models = p.findall('mica-engine-spyware-enabled/entry')
        alert = [x.get('name') for x in models if x.findtext('inline-policy-action') == 'alert']
        flag = p.findtext('cloud-inline-analysis')
        if models and alert and flag == 'yes':
            notes.append(f"anti-spyware {n}: {len(alert)} of {len(models)} C2 detector(s) on alert; review threat logs and requirements before changing actions")
        if models and flag != 'yes':
            notes.append(f"anti-spyware {n}: detector models present; inline cloud analysis {'explicitly disabled' if flag == 'no' else 'enable flag not captured; effective default unverified'}")
            steps.append(f"Review the effective inline cloud analysis setting and detector actions in anti-spyware {n}; enable or change actions only if required and supported by the applicable release and licence.")
    for n in a.predefined.get('vulnerability', []):
        notes.append(f"predefined vulnerability profile {n} referenced; assess captured settings separately from subscription entitlement")
        steps.append(f"Review the captured predefined '{n}' settings and the PAN-OS/content version. If a required setting is not enabled, select '{n}', Clone to a custom profile, configure and test it before changing rule/profile-group attachments.")
    return {'notes': notes, 'advice': {'steps': steps} if steps else None, 'audit': a}


def _coverage(a, u, rules_out=None):
    """Explicit configuration coverage; absent predefined defaults are unknown, never negative."""
    mt = re.match(r'^\.//profiles/([^/]+)/entry/(.+)$', u.get('xpath', ''))
    if not mt:
        return ''
    kind, rest = mt.groups()
    if a.template:
        if rules_out is not None:
            rules_out[id(u)] = (0, 0, [])
        a.coverage_hits[id(u)] = False
        return 'profile definitions assessed; no enabled allow-rule attachment observed'
    inuse, pre = a.in_use(kind), a.predefined.get(kind, [])
    if not inuse and not pre:
        a.coverage_hits[id(u)] = False
        return ''
    states = {}
    for n in sorted(set(inuse) | set(pre)):
        p = inuse.get(n)
        predefined = p is None
        if predefined:
            p = a.captured_profiles.get(kind, {}).get(n)
        els = p.findall(rest) if p is not None else []
        states[n] = (any(((e.text or '').strip() == u['text']) if 'text' in u else True for e in els)
                     if els else None if predefined else False)
    on = sorted(n for n, v in states.items() if v is True)
    off = sorted(n for n, v in states.items() if v is False)
    unknown = sorted(n for n, v in states.items() if v is None)
    with_kind = [e for e in a.allow if a.rule_profiles(e, kind) and e.get('name') not in a.own]
    got, missing, unverified = [], [], []
    for e in with_kind:
        values = [states.get(n) for n in a.rule_profiles(e, kind)]
        (got if True in values else unverified if None in values else missing).append(e.get('name'))
    if rules_out is not None:
        rules_out[id(u)] = (len(got), len(got) + len(missing), sorted(missing))
    a.coverage_unknown[id(u)] = sorted(unverified)
    a.coverage_hits[id(u)] = True if got else None if unverified else False
    label = {'url-filtering': 'URL', 'spyware': 'anti-spyware', 'vulnerability': 'vulnerability', 'virus': 'antivirus'}.get(kind, kind)
    return (f"explicit setting observed on {len(on)} of {len(states)} referenced {label} profile(s)"
            + (f" ({', '.join(on)})" if on else '')
            + (f"; not explicitly enabled on {', '.join(off)}" if off else '')
            + (f"; predefined setting/default unverified: {', '.join(unknown)}" if unknown else '')
            + (f"; by rule: {len(got)} of {len(got) + len(missing)} assessed allow rule(s); {len(unverified)} unverified rule(s)" if with_kind else ''))


def licence_benchmark(ctx):
    """Benchmark on licensing: per licence, is what it pays for configured (USED) and proven by the health checks (WORKING)?"""
    lic = ctx.get('licences')
    if not lic:
        raise NotAvailable('licence inventory')
    cfg = ctx.config()
    use, allow = profile_usage(cfg)
    decrypt = sum(r.findtext('disabled') != 'yes' and r.findtext('action') == 'decrypt'
                  for r in cfg.iterfind('.//rulebase/decryption/rules/entry'))
    done = {r['check_id']: r for r in ctx.results}
    capture = parse.fw_now(ctx.get('system'), required=False)
    today = registry.licence_capture_day(ctx.try_get('system', {}) or {})
    support = _support_valid(lic, today)
    availability = _valid(ctx)
    valid = availability.entitled
    # One row per canonical capability, preserving safe original records and all grant paths.
    groups = {}
    for row in lic:
        f = registry.licence_feature(row)
        key = f['id'] if f else 'unmatched:' + (row.get('feature') or '').lower()
        groups.setdefault(key, []).append(row)
    grouped = []
    for records in groups.values():
        primary = max(records, key=lambda row: (registry.licence_term(row, today) == 'valid', row.get('expires_date') or ''))
        grouped.append({**primary, '_records': records})
    seen = set(groups)
    for fid in sorted(valid):
        if fid in seen:
            continue
        if fid != 'globalprotect' and (registry.licence_by_id(fid) or {}).get('kind') != 'capability' and any(fid in registry.licence_covers(other) and (registry.licence_by_id(other) or {}).get('kind') not in ('bundle', 'tenant') for other in valid if other != fid):
            continue
        sources = availability.grants.get(fid, [])
        # Expand observed bundles and restricted capability/agent/tenant inclusions only.
        if not any((registry.licence_by_id(g['source']) or {}).get('kind') in ('bundle', 'tenant') or g['source'] in ('prisma_access_agent','ai_access_security','enterprise_dlp') for g in sources):
            continue
        source = next(g for g in sources if g['source'] != fid)
        grouped.append(dict(feature=registry.licence_by_id(fid)['name'], expires=source.get('expires'), _derived=True, _fid=fid, _records=[]))
    lic = grouped
    out, tally, gaps = [], {}, {}
    atp = _atp_inline(cfg, ctx.try_get('predefined_security_profiles'))
    for l in lic:
        f = registry.licence_by_id(l['_fid']) if l.get('_derived') else registry.licence_feature(l)
        term = 'valid' if l.get('_derived') else registry.licence_term(l, today)
        uncertain = not f or f.get('candidate') or term == 'unknown'
        readiness = registry.licence_readiness(f, availability, ctx.get('system')) if f and not uncertain else {'state':'unverified','notes':[]}
        evid, linked, used, cover, part, loggap = [], [], None, {}, [], []
        hits = []
        upper = _included_in(f, lic, today) if f else None
        if upper and upper.get('kind') == 'bundle' and term == 'valid' and not l.get('_derived'):
            # A bundle is an additional grant path, not a reason to suppress a valid
            # directly recorded capability or replace its commercial terms.
            upper = None
        for u in (f or {}).get('use', []):
            if 'profile_type' in u:
                hit = use[u['profile_type']] > 0
                evid.append(f"{u['meaning']}: {use[u['profile_type']]} of {allow}")
            else:
                els = cfg.findall(u['xpath'])
                hit = any(((e.text or '').strip() == u['text']) if 'text' in u else True for e in els)
                cov = _coverage(atp['audit'], u, cover)
                if id(u) in atp['audit'].coverage_hits:
                    hit = atp['audit'].coverage_hits[id(u)]
                evid.append(f"{u['meaning']}: {cov if cov else ('yes' if hit else 'no')}")
            hits.append(hit)
        used = True if True in hits else None if None in hits or not hits else False
        unverified_rules = sorted({n for u in (f or {}).get('use', []) for n in atp['audit'].coverage_unknown.get(id(u), [])})
        scm = (f or {}).get('id') in ('strata_cloud_manager', 'scm_essentials', 'scm_pro', 'aiops_premium')
        if scm:
            flag = cfg.findtext('.//deviceconfig/system/device-telemetry/device-health-performance')
            telemetry = 'enabled' if flag == 'yes' else 'disabled' if flag == 'no' else 'not captured'
            evid = [f'Health/performance telemetry setting: {telemetry}; SCM tenant association and telemetry transmission unverified.']
            used = None
        linked = [r for cid, r in done.items() if any(cid == h or (h.endswith('.') and cid.startswith(h)) for h in (f or {}).get('health', []))]
        part = [u for u in (f or {}).get('use', []) if 0 < cover.get(id(u), (0, 0))[0] < cover.get(id(u), (0, 0))[1]]
        warns = [r for r in linked if r['status'] == 'warn']
        loggap = sorted({x for r in warns for x in (r['evidence'].get('not_forwarded') or [])}) if warns and all(r['evidence'].get('config_gap_only') for r in warns) else []
        if (part or loggap) and not upper:
            gaps[l.get('feature')] = {'rules': sorted({n for u in part for n in cover[id(u)][2]}), 'logs': loggap}
        if upper and not l.get('_derived'):
            state = 'included'
            evid.append(f"included in {upper['name']}" + (' (this row shows expired - a leftover the higher tier replaces)' if registry.licence_expired(l, today) else ''))
        elif uncertain:
            state = 'unknown licence'
            evid.append('Unconfirmed match or licence term; this row grants no inferred capability.' if f else 'Unrecognised licence label; no entitlement inferred.')
        elif term == 'expired' and (f or {}).get('kind') != 'warranty':
            state = 'expired'
        elif (f or {}).get('kind') in ('retired', 'capacity', 'tenant', 'bundle', 'capability'):
            state = 'entitlement'
            evid.append({'retired': 'retired by Palo Alto - kept for the record', 'capacity': 'capacity / platform entitlement',
                         'tenant': 'tenant entitlement; association and operation unverified', 'bundle':'documented bundle inclusions; each feature assessed separately', 'capability':f.get('adds', 'restricted scope')}[f['kind']])
        elif (f or {}).get('kind') == 'warranty':
            state = 'entitlement'
            evid.append(f"replaced by the support contract ({support})" if support else 'no valid support contract found')
        elif registry.licence_expired(l, today):
            state = 'expired'
        elif not f:
            state = 'unknown licence'
        else:
            if f['id'] not in availability:
                state = 'prerequisite unverified'
            elif any((r.get('evidence', {}).get('observed_check_status') or r['status']) == 'bad' for r in linked):   # a failing cloud service outranks partial use
                state = 'component fault observed'
            elif used is False:
                state = 'configuration not observed'
            elif (not f['health'] or any(not any(cid == h or (h.endswith('.') and cid.startswith(h)) for cid in done) for h in f['health'])
                  or any(r['status'] not in ('ok', 'warn', 'bad') for r in linked)) and (f['use'] or f['health']):
                state = 'operation unverified'
                evid.append('configuration use does not prove operation; required operational evidence is absent or untested')
            elif (part or loggap) and (not warns or loggap):   # configuration gaps cannot hide an operational warning
                state = 'partly configured'
                gaps[l.get('feature')] = {'rules': sorted({n for u in part for n in cover[id(u)][2]}), 'logs': loggap}
            elif any(r['status'] == 'warn' for r in linked):
                state = 'component warning observed'
            elif not f['use'] and not f['health']:
                state = 'entitlement' if f.get('kind') in ('support', 'free') else 'operation unverified'
            elif used is None:
                state = 'operation unverified'
            else:
                state = 'component checks passed'
            if f.get('use_note') and state == 'configuration not observed':   # do not claim 'configuration not observed' for what the configuration cannot show
                state = 'use not visible'
                evid.append(f['use_note'])
            if f.get('kind') == 'free':   # no-cost licence: shown, never counted as paid value
                state = 'entitlement'
        if (f or {}).get('name') == 'Advanced Threat Prevention' and atp['notes']:
            evid += atp['notes']
        # Count each subscription capability once; bundle/tenant/capacity and non-production terms are informational.
        type_values = {registry.licence_type(row) for row in l.get('_records', [])}
        if not type_values:
            type_values = {g['type'] for g in availability.grants.get((f or {}).get('id'), [])}
        if not type_values:
            type_values = {'not stated'}
        types = sorted(type_values)
        active_types = {g['type'] for g in availability.grants.get((f or {}).get('id'), [])}
        lower = bool(f and any((registry.licence_feature(row) or {}).get('kind') != 'bundle' and (registry.licence_feature(row) or {}).get('id') != f['id'] and f['id'] in registry.licence_covers((registry.licence_feature(row) or {}).get('id', '')) and registry.licence_term(row,today) == 'valid' for row in lic if not row.get('_derived')))
        measured = not uncertain and not lower and (f or {}).get('kind') not in ('free','retired','capacity','tenant','bundle','capability','support','warranty') and any(t in ('not stated','production') for t in (active_types or set(types)))
        limited = bool(f and not upper and f.get('needs_decryption') and not decrypt and used)
        name = (f or {}).get('name', l.get('feature'))
        problems = [f"{r['title']}: {r['status']}" for r in linked if r['status'] in ('bad', 'warn')]
        # 1.9.5 (PH-205): a device certificate that is invalid or overdue for renewal is ONE root cause for every cloud licence - each such row
        # names it first, so an expiry reads as one fix, not one failure per service
        dc = done.get('system.device_certificate')
        if dc and dc['status'] in ('bad', 'warn') and name in (dc.get('evidence', {}).get('cloud_licences_depending') or []):
            dl = dc['evidence'].get('days_left')
            fine = (dc['evidence'].get('validity') or '').lower() == 'valid' and dl is not None and dl >= 0
            problems.insert(0, 'depends on the device certificate (' + (f"{dl} days left, the automatic renewal has not happened" if fine else 'not valid')
                            + ') - one root cause for every cloud licence: fix it first')
        # the next tier and what it adds (owner 18 Oct 2026: "a link to the increased licensed level features on palo alto website and also
        # excplain the advantages of obtaining these licenses") - information, never a fault
        up = registry.licence_upgrade(f['id'], valid) if f and state not in ('included', 'expired', 'unknown licence') else None
        required = (f or {}).get('health', [])
        component_statuses = {r['check_id']: r.get('evidence', {}).get('observed_check_status') or r['status'] for r in linked}
        operation = ('fault observed' if 'bad' in component_statuses.values() else
                     'warning observed' if 'warn' in component_statuses.values() else
                     'linked checks passed' if required and linked and all(any(cid == h or (h.endswith('.') and cid.startswith(h)) for cid in done) for h in required)
                     and all(r['status'] == 'ok' for r in linked) else 'unverified')
        # A component observation survives absent/expired/included entitlement and readiness limits.
        # No collection of these checks establishes transactions or enforcement for the whole feature.
        if measured:
            tally.setdefault(state, []).append(l.get('feature'))
        safe = [{k: redact_text(str(row[k]))[:600] for k in ('feature','description','issued','expires','expired','expires_date','type','license-type','licence-type','base_license','log_storage_tb','sku','tokens','deployment_type') if row.get(k)} for row in l.get('_records', [])]
        grants = availability.grants.get((f or {}).get('id'), [])
        ls = 'unknown' if uncertain else 'included' if upper or l.get('_derived') else term
        record_note = 'Observed records preserve their individual terms; one valid grant can cover an expired duplicate.' if len(safe) > 1 else ''
        metadata_columns = [(k, label) for k, label in [('issued','Issued'),('type','Type'),('license-type','License type'),('licence-type','Licence type'),('base_license','Base licence'),('log_storage_tb','Log storage TB'),('sku','SKU'),('tokens','Licence token count'),('deployment_type','Deployment type')] if any(k in row for row in safe)]
        if any(k in row for row in safe for k in ('sku','tokens','deployment_type')):
            record_note += (' ' if record_note else '') + 'SKU, licence token count and deployment type are captured metadata; they do not grant additional features.'
        record_tables = [{'title':'Observed licence records','columns':[{'key':k,'label':label} for k,label in [('feature','Feature in file'),('description','Description'),('expires','Expiry'),('expired','Expired flag')]],'rows':safe,'note':record_note}] if safe else []
        if metadata_columns:
            record_tables.append({'title':'Captured licence metadata','columns':[{'key':k,'label':v} for k,v in [('feature','Feature in file'),('field','Field'),('value','Captured value')]],
                                  'rows':[dict(feature=row.get('feature',''),field=label,value=row[k]) for row in safe for k,label in metadata_columns if k in row],
                                  'note':'Metadata is retained as captured; licence names and terms determine entitlement.'})
        out.append(result('licences.value.' + ((f or {}).get('id') or ('unmatched_' + hashlib.sha256((name or '').encode()).hexdigest()[:12])), 'licences',
                          f"Licensed feature - {l.get('feature')}", LIC_STATUS[state],
                          f"{state.upper()}" + (f" · {(f or {}).get('unlocks', '')}" if f else '') + (' · ' + '; '.join(evid) if evid else '')
                          + (' · ' + '; '.join(problems) if problems else '') + (' · no enabled decrypt rule found; encrypted-traffic coverage unverified' if limited else '')
                          + f" · expires {l.get('expires', '?')}",
                          dict(feature=l.get('feature'), canonical_feature=(f or {}).get('name', l.get('feature')), state=state, used_evidence=evid, linked_checks={r['check_id']: r['status'] for r in linked},
                               linked_component_observations=[dict(check_id=r['check_id'], status=component_statuses[r['check_id']], summary=r['summary']) for r in linked],
                               feature_operation='unverified', transaction_outcome='not assessed', enforcement='unverified',
                               licensed=(False if term == 'expired' and not upper else None if uncertain else True), configured=used,
                               licence_status=ls, licence_types=types, match_method=(f or {}).get('match_method','documented inclusion' if l.get('_derived') else 'unrecognised'),
                               records=safe, grant_paths=grants, record_note=record_note, expiry_conflicts=registry.licence_conflicts(l, today), value_measured=False, summary_included=measured, commercial_value_assessed=False, readiness=readiness,
                               name_evidence=(f or {}).get('name_evidence', {'surface': 'documented inclusion' if l.get('_derived') else 'unrecognised'}),
                               expires=l.get('expires'), gateway_configured=bool(cfg.findall('.//global-protect-gateway/entry')) if (f or {}).get('id') in ('globalprotect','prisma_access_agent') else None,
                               configuration_state=('not observed; client-dependent use unverified' if (f or {}).get('use_note') and used is False else
                                                    ('telemetry ' + telemetry + '; SCM association unverified') if scm else
                                                    ('setting observed; ' if used else '') + f'settings unverified on {len(unverified_rules)} rule(s)' if unverified_rules else
                                                    'partly configured' if part or loggap else 'configured' if used else 'not observed in assessed scope' if used is False else 'not assessed'),
                               configuration_gaps=gaps.get(l.get('feature'), {}), configuration_unverified_rules=unverified_rules,
                               **(dict(telemetry_configuration=telemetry, tenant_association='unverified', telemetry_transmission='unverified') if scm else {}), decryption_coverage='unverified',
                               operation=operation,
                               required_health_checks=(f or {}).get('health', []),
                               limited_by_no_decryption=limited, registry_id=(f or {}).get('id', ''),
                               registry_confidence=('candidate string - not yet confirmed on a real firewall' if (f or {}).get('candidate') else (f or {}).get('confidence', '')),
                               view_tables=record_tables),
                          {'component fault observed': 'A linked component check reports a fault; review its evidence and applicability.',
                           'configuration not observed': 'Configuration attachment/use was not observed in the assessed scope; review the feature requirements and site policy.',
                           'partly configured': ('Captured forwarding evidence identifies a log-type configuration gap; collector receipt remains unverified.' if loggap and not part else
                                           'The relevant setting is attached to some assessed allow rules; review the recorded gaps against site policy.'),
                           'component warning observed': 'Licensed and configured, but a linked check needs attention.',
                           'expired': 'The supplied record reports expiry; confirm the current entitlement and requirements before changes.'}.get(state, ''),
                          atp['advice'] if (f or {}).get('name') == 'Advanced Threat Prevention' and atp['advice'] and state in ('configuration not observed', 'component warning observed', 'partly configured')
                          else {'steps': [r['fix'] for r in linked if r['status'] == 'warn' and r.get('fix') and r['check_id'].startswith('logging.collector.')]}
                          if state == 'partly configured' and loggap and not part
                          else {'steps': [f"Fix the linked check(s) first: {'; '.join(problems)}"]} if state in ('component fault observed', 'component warning observed') and problems
                          else {'steps': ['Confirm the recorded expiry and current entitlement with the administrator before changing configuration or contracts.']} if state == 'expired' else None))
        if up:
            out[-1]['licence'] = {**up, 'kind': 'upgrade'}
    nod = sum(1 for row in out if row['evidence'].get('limited_by_no_decryption'))
    st = 'bad' if any(row['evidence']['operation'] == 'fault observed' for row in out) or tally.get('expired') else 'warn' if gaps or any(row['evidence']['operation'] == 'warning observed' for row in out) else 'info'
    gap_txt = '; '.join(name + ' (' + '; '.join(v for v in (
        f"{len(g['rules'])} rule(s) without the setting: {', '.join(g['rules'][:8])}" if g.get('rules') else '',
        'generated but not forwarded: ' + ', '.join(g['logs']) if g.get('logs') else '') if v) + ')' for name, g in gaps.items())
    passed = sum(row['evidence']['operation'] == 'linked checks passed' for row in out)
    faults = [row['evidence']['feature'] for row in out if row['evidence']['operation'] == 'fault observed']
    warnings = [row['evidence']['feature'] for row in out if row['evidence']['operation'] == 'warning observed']
    summary = (f"licence evidence: {len(out)} recognised/unmatched record groups; {passed} with required linked component checks passed; feature-level operation and enforcement unverified"
               + (f" · {len(faults)} linked component fault(s): {', '.join(faults)}" if faults else '')
               + (f" · {len(warnings)} linked component warning(s): {', '.join(warnings)}" if warnings else '')
               + (' · configuration gaps: ' + gap_txt if gaps else '')
               + (f" · encrypted-traffic coverage unverified for {_n(nod, 'licence')} (no enabled decrypt rule found)" if nod else ''))
    fix = ['Review the recorded component faults/warnings and configuration gaps against their source, time and scope. ' + gap_txt] if st in ('bad', 'warn') else []
    # Missing core subscription families stay visible even when their checks are inapplicable.
    # A missing optional subscription is never a failed health control or part of the value denominator.
    observed = {registry.licence_feature(l).get('id') for l in lic
                if registry.licence_feature(l)}
    for fid in ('threat_prevention', 'wildfire', 'url_filtering', 'dns_security', 'globalprotect', 'sd_wan', 'strata_logging_service'):
        if fid in valid or fid in observed:
            continue
        if fid in availability.uncertain:
            f = registry.licence_by_id(fid)
            out.append(result('licences.value.' + fid, 'licences', 'Licensed feature - ' + f['name'], 'unknown',
                              'Licence match or term unverified; an ambiguous record may cover this feature.',
                              dict(feature=f['name'], registry_id=fid, licence_status='unknown', licensed=None, configured=None, configuration_state='not assessed', operation='unverified', feature_operation='unverified', enforcement='unverified', state='unknown licence')))
            continue
        f = registry.licence_by_id(fid)
        hits = [use[u['profile_type']] > 0 if 'profile_type' in u else
                any((e.text or '').strip() == u['text'] if 'text' in u else True for e in cfg.findall(u['xpath'])) for u in f['use']]
        configured = any(hits) if hits else None
        config_state = ('not observed; client-dependent use unverified' if fid == 'globalprotect' and not configured else
                        'configured' if configured else 'not observed in assessed scope' if hits else 'not assessed')
        gateway = bool(cfg.findall('.//global-protect-gateway/entry')) if fid == 'globalprotect' else None
        note = ('Basic Windows/macOS VPN does not require this subscription; HIP and other subscription-only features do.'
                if fid == 'globalprotect' else 'Optional subscription absence is not a health failure.')
        out.append(result('licences.value.' + f['slug'], 'licences', 'Licensed feature - ' + f['name'], 'info',
                          'Subscription not found in this file. ' + note,
                          dict(feature=f['name'], state='not recorded', licence_status='not found in file', licensed=None,
                               configured=configured, configuration_state=config_state, operation='not assessed', feature_operation='unverified', enforcement='unverified', expires=None,
                               gateway_configured=gateway, registry_id=fid, used_evidence=[note], linked_checks={}),
                          ''))
        out[-1]['licence'] = registry.licence_offer([fid], note)
    tenant_rows = [{'feature':f['name'],'visibility':'recorded in inventory' if f['id'] in valid else 'not observable from this TSF; verify tenant/contract'} for f in registry.licences()['features'] if f.get('visibility') == 'tenant']
    out.append(result('licences.visibility','licences','Cloud and contract licence visibility','info','A missing local licence row does not establish absence of a cloud contract, tenant association or credit balance.',
                      {'capture_date':today.isoformat() if today else None,'registry_version':registry.licences()['version'],'view_tables':[{'title':'Cloud and contract visibility','columns':[{'key':'feature','label':'Service'},{'key':'visibility','label':'Evidence in this file'}],'rows':tenant_rows}]}))
    return [result('licences.benchmark' , 'licences', 'Licence assessment - configuration and operational evidence', st, summary,
                   {'tally': tally, 'allow_rules': allow, 'profile_use': dict(use), 'decryption_rules': decrypt, 'component_checks_passed': passed, 'feature_operation':'unverified', 'commercial_value_assessed':False,
                    'partly_used_rules': {n: g['rules'] for n, g in gaps.items()}, 'partly_used_logs': {n: g['logs'] for n, g in gaps.items() if g['logs']}},
                   ' '.join(x for x in fix if x) if st != 'ok' else '')] + out


NOISE_APPS = {'incomplete', 'insufficient-data', 'not-applicable', 'icmp', 'ping', 'ipv6-icmp', 'traceroute'}   # no new application in a ping


def catch_all_rules(cfg):
    """Names of the rules that catch whatever nothing else allowed: enabled deny / drop / reset rules from any source to any destination with
    application any, plus Palo Alto's interzone-default - judged from the configuration, never from a rule's name."""
    out = ['interzone-default']
    for r in cfg.iterfind('.//rulebase/security/rules/entry'):
        if (r.findtext('disabled') or 'no') == 'yes' or (r.findtext('action') or '') not in ('deny', 'drop', 'reset-client', 'reset-server', 'reset-both'):
            continue
        mem = lambda t: {x.text for x in r.iterfind(f'{t}/member')}
        if 'any' in mem('source') and 'any' in mem('destination') and 'any' in mem('application'):
            out.append(r.get('name'))
    return out


def new_denies(ctx):
    """New denies (1.7.3): (source, App-ID) pairs that a catch-all rule started dropping in the last 24 h and never dropped before in the
    window the traffic log covers - typically a host that began using a new application or cloud service (the rule that allows its traffic
    lacks the App-ID) or a server that suddenly talks to something new. Internal sources only: scans from the internet to the cleanup rule are
    expected. Input traffic_summary (live: log queries / the platform's log store); a tech support file holds no traffic log -> NOT TESTED."""
    title = 'New denies by a catch-all rule (last 24 h)'
    ts = ctx.get('traffic_summary')
    catch = set(catch_all_rules(ctx.config()))
    until, start = parse.pan_time(ts.get('until', '')), parse.pan_time(ts.get('from', ''))
    if not until or not start:
        raise NotAvailable('traffic log window')
    if until - start < dt.timedelta(hours=48):
        return [result('policy.new_denies', 'policy', title, 'info', f"the traffic log in this input covers {(until - start).total_seconds() / 3600:.0f} h - "
                       'new denies need at least 2 days to compare with', {'from': ts.get('from'), 'until': ts.get('until')})]
    cut = until - dt.timedelta(hours=24)

    def internal(ip):
        try:
            return not ipaddress.ip_address(ip).is_global
        except ValueError:
            return False
    new = [d for d in ts.get('denies', []) if d.get('rule') in catch and d.get('app') not in NOISE_APPS and internal(d.get('src', ''))
           and (parse.pan_time(d.get('first', '')) or until) >= cut and not d.get('before') and d.get('count', 0) >= ctx.options['new_deny_min']]
    new.sort(key=lambda d: -d.get('count', 0))
    allowed = {}
    for a in ts.get('allowed', []):
        allowed.setdefault(a.get('app'), []).append(a.get('rule'))
    ev = {'from': ts.get('from'), 'until': ts.get('until'), 'basis': ts.get('basis', ''), 'catch_all_rules': sorted(catch), 'new': new[:50]}
    if not new:
        return [result('policy.new_denies', 'policy', title, 'ok', f"no internal source started being denied by {', '.join(sorted(catch))} in the last 24 h "
                       f"({ts.get('basis') or 'traffic log'} {ts.get('from', '')[:10]} - {ts.get('until', '')[:10]})", ev)]
    quiet = dt.timedelta(hours=ctx.options['new_deny_quiet_hours'])
    for d in new:   # 1.7.4: still going on, or one burst that stopped (a host tried once - not seen since)
        f_, l_ = parse.pan_time(d.get('first', '')), parse.pan_time(d.get('last', '') or d.get('first', ''))
        d['span_s'] = int((l_ - f_).total_seconds()) if f_ and l_ else None
        d['stopped'] = bool(l_) and until - l_ > quiet
    going = [d for d in new if not d['stopped']]
    span = lambda d: (f"{d['span_s']} s" if d['span_s'] is not None and d['span_s'] < 120 else deep._dur(round(d['span_s'] / 60)) if d['span_s'] else '?')
    line = lambda d: ((f"one burst of {d.get('count', 0):,} {d['app']} from {d['src']} denied by {d['rule']} in {span(d)} on {d.get('first', '')[:16]}, "
                       f"not seen since {d.get('last', '')[:16]}") if d['stopped'] else
                      f"new: {d['app']} from {d['src']} denied by {d['rule']} since {d.get('first', '')[:16]} ({d.get('count', 0):,}; last {d.get('last', '')[:16]})"
                      + (f"; the same App-ID was allowed for {', '.join(sorted(set(allowed[d['app']]))[:3])} before" if allowed.get(d['app']) else ''))
    adv = {'steps': ['Confirm the traffic is legitimate (who / what on the host sends it, since when) before changing the policy.']
           + [f"{d['app']} from {d['src']}: if it is legitimate, add {d['app']} to the application group of the rule that should allow this host"
              + (f" (it is already allowed for {', '.join(sorted(set(allowed[d['app']]))[:3])})" if allowed.get(d['app']) else '')
              + '; if the host is a server that suddenly talks to a new cloud service, investigate the host first.' for d in new[:5]],
           'verify': ['Monitor > Traffic: ( app eq <app> ) and ( addr.src in <source> ) - allowed by the intended rule after the change']}
    new = going + [d for d in new if d['stopped']]
    r = result('policy.new_denies', 'policy', title, 'warn' if going else 'info', '; '.join(line(d) for d in new[:8]) + (f" (+{len(new) - 8} more)" if len(new) > 8 else ''), ev)
    if going:
        r['advice'] = adv
    return [r]


def _auth_events(ctx):
    """Login events for the best-practice checks: supplied by the host (auth_events) or the login events of the system log the source holds
    (tech support file). None when neither has any - unknown, never 'nobody logged in'."""
    a = ctx.try_get('auth_events')
    if a:
        return a
    sl = ctx.try_get('syslog') or []
    evs = [e for e in sl if e.get('eventid') == 'auth-success' or 'logged in via' in e.get('description', '')]
    return {'events': evs, 'since': min(e.get('time', '') for e in sl)[:10]} if evs else None


BP_STATUS = {'pass': 'ok', 'partial': 'warn', 'fail': 'bad', 'info': 'info', 'manual': 'unknown', 'untested': 'unknown',
             'review': 'review',   # review = REVIEW (an owner decision, not a fault - 1.7.4)
             'unlicensed': 'unlicensed'}   # NOT LICENSED (1.8.0): the firewall holds no licence for it - not scored, what the licence adds
BP_WORDS = {'pass': 'met', 'partial': 'partly met', 'fail': 'not met', 'info': 'information', 'manual': 'check by hand', 'untested': 'not tested',
            'review': 'to review', 'unlicensed': 'not licensed'}


def vpn_state(rows):
    """Tunnel rows of network.vpn_tunnels (evidence 'tunnels') -> {IKE gateway: its worst tunnel row}, or None without rows (1.9.5, PH-127).
    Public: a host platform that runs the best-practice audit on its own feeds it the newest health result (bestpractice.Audit(vpn_state=...))."""
    if not rows:
        return None
    rank = {'bad': 0, 'warn': 1, 'info': 2, 'ok': 3}
    out = {}
    for r in rows:
        if r['gateway'] not in out or rank.get(r['status'], 3) < rank.get(out[r['gateway']]['status'], 3):
            out[r['gateway']] = r
    return out


def _vpn_state(ctx):
    vt = next((r for r in getattr(ctx, 'results', []) if r['check_id'] == 'network.vpn_tunnels'), None)
    return vpn_state((vt or {}).get('evidence', {}).get('tunnels') if vt else None)


def best_practice(ctx):
    """Best-practice analysis (bestpractice.py, config only - works on every source). Palo Alto's predefined URL profiles come from the
    source when it holds them (live: show predefined; tech support file: predefined.xml; a host platform: provided=), else the carried
    observations for the firewall's content version."""
    pre = ctx.try_get('predefined_url') or None
    cfg = ctx.config()
    needs_ports = any(e.findtext('disabled') != 'yes' and e.findtext('action') == 'allow'
                      and 'any' not in bestpractice.m(e, 'application')
                      and set(bestpractice.m(e, 'service')) - {'any', 'application-default'}
                      for e in cfg.findall('.//security/rules/entry'))
    basis = ctx.provided.get('predefined_url_basis') or f"read from the {getattr(ctx.source, 'kind', 'source')}"
    res = bestpractice.Audit(ctx.config(), internet_zones=ctx.options.get('internet_zones'), predefined_url=pre, predefined_basis=basis,
                             content_version=(ctx.try_get('system', {}) or {}).get('app-version', ''),
                             collectors=ctx.try_get('logging'),   # log collector connections when the source holds them (LOG-SYSLOG)
                             url_usage=ctx.try_get('url_usage'),  # URL log per category / rule (live / platform) - encrypted-dns advice
                             auth_events=_auth_events(ctx),  # administrator logins per permitted entry (MGT-PERMITTED-BREADTH)
                             mgmt_link=(ctx.try_get('mgmt_if') or {}).get('state'),   # MGT port link state (MGT-PERMITTED-IP)
                             licensed=_valid(ctx),   # licences the firewall can use (parts of a test that need one - 1.8.0)
                             inbound_usage=ctx.try_get('inbound_usage'),   # traffic per inbound rule from logs (live / platform only - 1.9.0)
                             vpn_state=_vpn_state(ctx), site_policy=ctx.options.get('site_policy'),
                             captured_profiles=ctx.try_get('predefined_security_profiles'),
                             url_category_inventory=ctx.try_get('predefined_url_categories'),
                             application_catalogue=ctx.try_get('application_catalogue') if needs_ports else None).run()
    # An absent attachment is observable; the suitability of every profile for a
    # particular business/application flow is a separate owner decision.
    profile_controls = {'POL-PROFILES', 'PRF-ANTIVIRUS', 'PRF-VULNERABILITY', 'PRF-WILDFIRE', 'PRF-FILE-BLOCKING', 'PRF-URL-MALICIOUS', 'PRF-URL-SUSPICIOUS', 'PRF-DNS-SINKHOLE'}
    for row in res:
        if row['check_id'] in profile_controls:
            row['finding_kind'] = 'configuration baseline'
            row['applicability'] = 'Profile attachments and configured actions for the named rules.'
            if row['status'] in ('fail', 'partial'):
                advice = row.setdefault('advice', {})
                # Do not preselect an existing profile/group for unrelated flows.
                if row['check_id'] in {'POL-PROFILES', 'PRF-ANTIVIRUS', 'PRF-VULNERABILITY', 'PRF-WILDFIRE', 'PRF-FILE-BLOCKING'}:
                    advice.pop('cli', None)
    res = gate(res, ctx, bp=True)   # whole tests the firewall has no licence for -> NOT LICENSED, before the score (never scored)
    sc = bestpractice.score(res)
    counts = {s: sum(r['status'] == s for r in res) for s in ('pass', 'partial', 'fail', 'info', 'manual', 'untested', 'review', 'unlicensed')}
    crit = [r['title'] for r in res if r['status'] == 'fail' and r['severity'] in ('critical', 'high')]
    ad = adoption(ctx.config())
    adopt = result('bestpractice.adoption', 'best-practice', 'Captured capability and attachment inventory',
                   'info', f"{ad['allow_rules']} enabled allow rules; {ad['log_end_missing']} without an explicit session-end logging field. "
                   + 'Attachment percentages describe configuration inventory; per-flow applicability, entitlement and effective inspection are separate.', ad)
    assessed = sum(counts[s] for s in ('pass', 'partial', 'fail'))
    unverified = sum(counts[s] for s in ('untested', 'manual', 'review'))
    out = [result('bestpractice.score', 'best-practice', 'Assessed-control score (not a firewall health percentage)', 'info',
                  (f"{sc} % of scored controls" if sc is not None else 'No applicable best-practice checks were assessed from this input') + f" · {assessed} assessed, {unverified} unverified · {counts['pass']} pass, {counts['partial']} partial, {counts['fail']} fail"
                  + (f" · failing high / critical: {'; '.join(crit[:4])}" if crit else ''),
                  {'score': sc, 'counts': counts, 'assessed': assessed, 'unverified': unverified,
                   'coverage_pct': round(100 * assessed / (assessed + unverified)) if assessed + unverified else None,
                   'critical_or_high_failures': crit, 'comprehensive': False})] + [adopt]
    for r in res:
        out.append(result(f"bestpractice.{r['check_id']}", 'best-practice', f"[{r['area']}] {r['title']}", BP_STATUS.get(r['status'], 'info'),
                          f"{r['severity']} · {BP_WORDS.get(r['status'], r['status'])} · {r['evidence']}",
                          {'severity': r['severity'], 'status': r['status'], 'area': r['area'], **{k: r[k] for k in ('logging_assessment', 'authentication_assessment', 'password_assessment', 'assignment_assessment', 'recorded_observation', 'observed', 'zone_profile_assessment', 'recon_assessment', 'finding_kind', 'applicability', 'candidate_rules', 'unresolved_candidates', 'direction_references', 'assessment_limits', 'effective_policy', 'published_candidates', 'gateway_candidates', 'risk_action_observations', 'profile_assessment', 'url_category_observations', 'url_detection_observations', 'cleanup_assessment', 'crypto_assessment', 'object_reference_observations', 'address_scope_observations', 'nat_assessment') if k in r}, **({'full_text': r['evidence_full']} if r.get('evidence_full') else {})},
                          r['recommendation'] if r['status'] in ('fail', 'partial', 'review') else '', r.get('advice') if r['status'] in ('fail', 'partial', 'review') else None))
        if r.get('service_assessment'):
            ports = r['service_assessment']
            out[-1]['evidence']['service_assessment'] = ports
            if ports['findings']:
                out[-1]['evidence']['view_tables'] = [dict(title='App-ID service port exceptions',
                    columns=[dict(key=k, label=v) for k, v in [('rule','Rule'), ('application','Application'), ('service','Service'), ('defaults','Application defaults'), ('extra','Extra permitted ports')]],
                    rows=ports['findings'][:50],
                    note='Review required nonstandard ports before changing services. Complete rule details are included in the finding.' if len(ports['findings']) <= 50 else 'First 50 exceptions shown; complete rule details are included in the finding.')]
        if r.get('licence'):   # NOT LICENSED offer, or the part of the test this firewall is not licensed for (1.8.0)
            out[-1]['licence'] = r['licence']
            if r.get('verdict_if_licensed'):
                out[-1]['evidence']['verdict_if_licensed'] = r['verdict_if_licensed']
                out[-1]['evidence']['observed_check_status'] = BP_STATUS.get(r['verdict_if_licensed'], 'unknown')
                out[-1]['evidence']['licence_basis'] = 'required subscription evidence does not establish applicability'
    return out


BP_CHECKS = [('bestpractice.score', 'best-practice', 'Best-practice analysis', best_practice)]


def captured_profile_settings(ctx):
    return [profile_settings.inventory(ctx)]


CHECKS = [   # (check_id, area, title, function) - order is the report order
    ('system.identity', 'system', 'Firewall identity and uptime', identity),
    ('system.platform', 'system', 'Platform and capacity', platform_capacity),
    ('system.version_support', 'system', 'PAN-OS version support', version_support),
    ('system.device_certificate', 'system', 'Device certificate', device_certificate),
    ('system.certificates', 'system', 'Certificates', certificates),   # 1.9.0
    ('cloud.clients', 'cloud', 'Cloud security clients', cloud_clients),
    ('cloud.wildfire', 'cloud', 'WildFire public cloud', wildfire),
    ('cloud.url', 'cloud', 'PAN-DB URL filtering cloud', url_cloud),
    ('cloud.regions', 'cloud', 'Cloud regions in use', regions),
    ('cloud.ip_defense', 'cloud', 'Advanced IP Defense cloud connection', ip_defense),
    ('logging.cloud_forwarding', 'logging', 'Log forwarding', log_forwarding),
    ('logging.enhanced_app_logging', 'logging', 'Enhanced application logging', enhanced_app_logging),   # 1.8.1
    ('content.versions', 'content', 'Signature and content updates', content_updates),
    ('content.update_jobs', 'content', 'Update jobs', update_jobs),
    ('licences.expiry', 'licences', 'Licences', licences),
    ('policy.own_traffic_rule', 'policy', 'Rule for the firewall own traffic', own_traffic_rule),
    *deep.CHECKS, *deep.LATE_CHECKS,                                                 # deeper tests from the tech-support-file research
    ('profiles.settings', 'policy', 'Captured security-profile settings (unscored)', captured_profile_settings),
    ('licences.benchmark', 'licences', 'Licence benchmark', licence_benchmark),   # last: reads the results of all checks above
]
