"""Cloud endpoint registry (endpoints.json): which Palo Alto service a host name belongs to, its region and the App-IDs it needs."""
import concurrent.futures
import datetime as dt
import fnmatch
import json
import re
import pkgutil
import socket

_DATA = None


def data():
    global _DATA
    if _DATA is None:
        _DATA = json.loads(pkgutil.get_data(__package__, 'endpoints.json'))   # works from a folder and from the single-file .pyz
    return _DATA


def classify(host):
    """host name -> (service dict or None, region text)."""
    host = (host or '').split(':')[0].lower().strip('.')
    for s in data()['services']:
        if any(fnmatch.fnmatch(host, p) for p in s['fqdns']):
            return s, region(host, s)
    return None, region(host, None)


def region(host, service):
    if service and host in service.get('regions', {}):
        return service['regions'][host]
    labels = data().get('region_labels', {})
    parts = host.split('.')[:-2]
    for part in parts:                      # whole labels first ('br-prd1.nl.cdl' -> nl), then hyphen tokens ('ingest-eu1')
        if part in labels:
            return labels[part] + ' (from the host name)'
    for part in parts:
        for token in part.split('-')[1:]:
            if token in labels:
                return labels[token] + ' (from the host name)'
    return 'not stated (global endpoint)'


def by_ctd_client(name):
    for s in data()['services']:
        if name in s.get('ctd_clients', []):
            return s
    return None


def resolve(hosts, timeout=8):
    """{ip: host} for a list of host names, resolved from where this check runs (CDN answers can differ by resolver)."""
    out = {}

    def one(h):
        try:
            return h, {a[4][0] for a in socket.getaddrinfo(h, None, socket.AF_INET)}
        except OSError:
            return h, set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        futs = [ex.submit(one, h) for h in hosts]
        done, _ = concurrent.futures.wait(futs, timeout=timeout)
        for f in done:
            h, ips = f.result()
            for ip in ips:
                out.setdefault(ip, h)
    return out


_LIC = None
_VER = None


def versions():
    global _VER
    if _VER is None:
        _VER = json.loads(pkg_data('versions.json'))
    return _VER


def assessment_version_scope(system, config=None):
    """Bind the product range to recorded software/schema facts, before checks run."""
    supported = versions()['support']['majors']
    values = [('running software', (system or {}).get('sw-version'))]
    if config is not None:
        values += [('configuration detail', config.get('detail-version')),
                   ('configuration schema', config.get('version'))]
    facts = []
    for source, raw in values:
        value = str(raw).strip() if raw is not None else ''
        match = re.fullmatch(r'(\d+)\.(\d+)(?:\.(\d+))?(?:-[A-Za-z0-9]+(?:[-.][A-Za-z0-9]+)*)?', value)
        facts.append(dict(source=source, value=value, state='explicit' if match else 'invalid' if value else 'not recorded',
                          major=int(match[1]) if match else None, train=f'{int(match[1])}.{int(match[2])}' if match else None))
    explicit = [f for f in facts if f['state'] == 'explicit']
    majors = {f['major'] for f in explicit}
    if len(majors) > 1:
        state, reason = 'conflicting versions', 'Recorded PAN-OS major versions conflict. Provide matching software and configuration evidence; health checks were not run.'
    elif any(f['state'] == 'invalid' for f in facts):
        state, reason = 'invalid version', 'A recorded PAN-OS version cannot be read. Provide a file with a complete PAN-OS version; health checks were not run.'
    elif not explicit:
        state, reason = 'version not recorded', 'This file does not include a PAN-OS version. Provide version evidence to assess this file; health checks were not run.'
    elif not majors <= set(supported):
        state, reason = 'outside supported range', f'PAN-OS {explicit[0]["value"]} is outside the supported range. FirewallVitals assesses PAN-OS 10, 11 and 12 only; health checks were not run.'
    else:
        state, reason = 'supported', 'PAN-OS major version is within the supported 10–12 assessment range. Individual feature and input-coverage conditions apply.'
    return dict(state=state, allowed=state=='supported', supported_majors=supported, facts=facts, reason=reason,
                selected_version=explicit[0]['value'] if explicit else None,
                basis='recorded software/configuration versions; no newest-release fallback')


def pkg_data(name):
    return pkgutil.get_data(__package__, name)



def licences():
    global _LIC
    if _LIC is None:
        _LIC = json.loads(pkgutil.get_data(__package__, 'licences.json'))
        validate_licences(_LIC)
    return _LIC


def validate_licences(reg):
    """Fail closed on broken inclusion graphs and ambiguous exact labels."""
    by = {f['id']: f for f in reg['features']}
    if len(by) != len(reg['features']):
        raise ValueError('duplicate licence id')
    aliases = {}
    for f in by.values():
        for label in f.get('match', []):
            label = ' '.join(label.lower().split())
            if label in aliases and aliases[label] != f['id']:
                raise ValueError('ambiguous licence alias: ' + label)
            aliases[label] = f['id']
        refs = f.get('covers', []) + [i for q in f.get('requires', []) for i in q]
        if any(i not in by for i in refs):
            raise ValueError('unknown licence reference: ' + f['id'])
    def visit(i, path):
        if i in path:
            raise ValueError('licence inclusion cycle: ' + i)
        for child in by[i].get('covers', []):
            visit(child, path | {i})
    for i in by:
        visit(i, set())


def licence_feature(row):
    """Exact labels only. The documented Gateway description outranks its old heading."""
    row = {'feature': row} if isinstance(row, str) else row or {}
    n = ' '.join((row.get('feature') or '').split()).lower()
    description = ' '.join((row.get('description') or '').split()).lower()
    feats = licences()['features']
    # Commercial types are a separate dimension. Strip only a whole documented type token.
    base = re.sub(r'\s*(?:\((?:eval|evaluation|trial|lab|nfr|prod|production)\)|[- ]\s*(?:eval|evaluation|trial|lab|nfr|prod|production))$', '', n).strip()
    if base in ('gateway', 'globalprotect gateway') and description == 'gateway license for prisma access agent':
        return {**licence_by_id('prisma_access_agent'), 'match_method': 'feature and description',
                'name_evidence': {'surface': 'documented licensing-page heading and description',
                                  'source': licence_by_id('prisma_access_agent')['page']['url'],
                                  'note': 'New heading not yet field-validated in an owner TSF.'}}
    # A type word can be part of the actual OS label (IoT Trial). Preserve that
    # complete identity before considering a separately appended commercial type.
    for label in dict.fromkeys((n, base)):
        for f in feats:
            if label in (m.lower() for m in f['match']):
                return {**f, 'match_method': 'exact label' if label == n else 'exact label with licence type',
                        'name_evidence': licences().get('name_evidence', {}).get(label, {'surface': 'documented product label',
                            'source': (f.get('page') or {}).get('url', ''), 'note': 'CLI spelling not field-validated.'})}
    for f in feats:
        if base in (m.lower() for m in f.get('candidates', [])):
            return {**f, 'candidate': True, 'match_method': 'unconfirmed candidate', 'name_evidence': {'surface': 'unconfirmed candidate'}}
    return None


def licence_type(row):
    text = ' '.join(str(row.get(k) or '') for k in ('feature', 'description', 'type', 'license-type', 'licence-type'))
    found = []
    for label, pattern in [('evaluation', r'\b(?:eval|evaluation|trial)\b'), ('lab', r'\blab\b'),
                           ('NFR', r'\bnfr\b'), ('production', r'\b(?:prod|production)\b')]:
        if re.search(pattern, text, re.I):
            found.append(label)
    return ', '.join(found) if found else 'not stated'


def licence_by_id(i):
    return next((f for f in licences()['features'] if f['id'] == i), None)


def licence_ids(name):
    """Registry ids for a licence named in the engine's own data ('Threat Prevention or Advanced Threat Prevention', 'WildFire / Advanced
    WildFire', 'SaaS Security Inline (ACE)'): by registry name, id, firewall string or candidate. [] when the text names no licence ('free service')."""
    out = []
    for part in re.split(r' or | / |,', re.sub(r'\s*\(.*?\)', '', name or '')):
        p = part.strip().lower()
        if not p:
            continue
        for f in licences()['features']:
            if p in (f['name'].lower(), f['id']) or p in (m.lower() for m in f['match'] + f.get('candidates', [])) \
                    or (p == 'wildfire' and f['id'] == 'wildfire') or (p == 'url filtering' and f['id'] == 'url_filtering'):
                out.append(f['id'])
                break
    return out


def licence_date(row):
    try:
        return dt.date.fromisoformat(str(row.get('expires_date') or ''))
    except (ValueError, TypeError):
        return None


class LicenceDay(dt.date):
    """UTC expiry calendar bounds, independent of the analysing computer's clock."""
    pass


def licence_capture_day(system):
    from . import parse
    raw = str(system.get('time') or '').strip()
    try:
        captured = dt.datetime.fromisoformat(raw.replace('Z', '+00:00'))
    except ValueError:
        captured = parse.fw_now(system, required=False)
    if not captured:
        return None
    zone = system.get('timezone') or system.get('time-zone')
    if not captured.tzinfo and zone:
        # Keep native and browser interpretation identical without an optional host tz database.
        if str(zone).upper() in ('UTC', 'GMT', 'ETC/UTC'):
            captured = captured.replace(tzinfo=dt.timezone.utc)
        else:
            offset = re.fullmatch(r'(?:UTC|GMT)?([+-])(\d{2}):?(\d{2})', str(zone), re.I)
            if offset and int(offset[2]) <= 14 and int(offset[3]) < 60 and (int(offset[2]) < 14 or int(offset[3]) == 0):
                minutes = (int(offset[2])*60+int(offset[3])) * (-1 if offset[1]=='-' else 1)
                captured = captured.replace(tzinfo=dt.timezone(dt.timedelta(minutes=minutes)))
    known = captured.tzinfo is not None
    center = captured.astimezone(dt.timezone.utc).date() if known else captured.date()
    day = LicenceDay(center.year, center.month, center.day)
    # Unzoned local clocks cannot establish the UTC date at the expiry boundary.
    day.earliest = center if known else (captured - dt.timedelta(hours=14)).date()
    day.latest = center if known else (captured + dt.timedelta(hours=12)).date()
    day.basis = 'captured UTC instant' if known else 'captured local clock; UTC offset not established'
    return day


def licence_conflicts(row, today):
    flag = str(row.get('expired') or '').strip().lower()
    end = licence_date(row)
    early, late = getattr(today, 'earliest', today), getattr(today, 'latest', today)
    notes = []
    if flag and flag not in ('yes', 'no'):
        notes.append('unrecognised expiry flag')
    if row.get('expires_date') and not end:
        notes.append('unreadable expiry date')
    if flag == 'yes' and ((row.get('expires') or '').lower() in ('never', 'perpetual') or (end and late and end >= late)):
        notes.append('expired flag conflicts with the supplied expiry term/date')
    if flag == 'no' and end and early and end < early:
        notes.append('active flag conflicts with the supplied expiry date')
    return notes


def licence_expired(row, today):
    """Vendor expiry is 00:00 GMT on the day following the recorded expiry date."""
    if (row.get('expired') or '').lower() == 'yes':
        return True
    end = licence_date(row)
    earliest = getattr(today, 'earliest', today)
    return end is not None and earliest is not None and end < earliest


def licence_term(row, today):
    if licence_conflicts(row, today):
        return 'unknown'
    if licence_expired(row, today):
        return 'expired'
    end = licence_date(row)
    early, late = getattr(today, 'earliest', today), getattr(today, 'latest', today)
    if end and early and late and early <= end < late:
        return 'valid' if str(row.get('expired') or '').lower() == 'no' else 'unknown'
    if (end and today is not None) or (row.get('expires') or '').lower() in ('never', 'perpetual'):
        return 'valid'
    return 'unknown'


_PLAT = None


def platforms():
    global _PLAT
    if _PLAT is None:
        _PLAT = json.loads(pkg_data('platforms.json'))
        seen = set()
        for entry in _PLAT['hardware']:
            if seen.intersection(entry['models']):
                raise ValueError('duplicate exact hardware model')
            seen.update(entry['models'])
            if entry['eol'] < entry['eos']:
                raise ValueError('invalid hardware lifecycle dates')
    return _PLAT


def hardware_policy(model):
    model = (model or '').strip().upper()
    return next((entry for entry in platforms()['hardware'] if model in entry['models']), None)


def hardware_extension(model, train):
    entry = hardware_policy(model)
    return entry['eol'] if entry and train in entry.get('extended_trains', []) else None


def platform_profile(system, licence_rows=(), today=None):
    """Observed platform/capacity, with model, purchasing-channel and term evidence kept apart."""
    # Keep complete values for evaluation and final output masking; clipping a URL
    # here can remove its @ delimiter while leaving a password prefix visible.
    clean = lambda value: str(value or '').strip()
    model = clean(system.get('model'))
    virtual = model.upper() in ('PA-VM', 'PA-VM-FLEX', 'VM-SERIES')
    hardware = bool(re.fullmatch(r'PA-\d+(?:R)?', model.upper()))
    kind = 'VM-Series' if virtual else 'PA-Series hardware' if hardware else 'management appliance' if model.lower() == 'panorama' or re.fullmatch(r'M-\d+', model.upper()) else 'unresolved'
    observed = {k: clean(system[k]) for k in ('model', 'vm-license', 'vm-mode', 'vm-cap-tier', 'vm-cpu-count', 'num-cpus', 'ram-in-gb', 'multi-vsys', 'licensed-device-capacity') if system.get(k) is not None}
    records = [row for row in licence_rows if (licence_feature(row) or {}).get('id') in ('vm_capacity', 'vm_flex')]
    conflicts, notes = [], []
    runtime = clean(system.get('vm-license')).upper()
    fixed = set(platforms()['vm_fixed_models'])
    def capacity(value):
        value = clean(value).upper()
        if value in fixed:
            return 'fixed', value
        match = re.fullmatch(r'VM-SERIES-(\d{1,2})', value)
        if match and 1 <= int(match.group(1)) <= 64:
            return 'flexible', value
        return 'unresolved', value
    runtime_model, _ = capacity(runtime)
    described = []
    for row in records:
        description = clean(row.get('description'))
        # A bounded, complete description form; generic PA-VM and CPU/RAM alone are insufficient.
        match = re.fullmatch(r'(?:Standard\s+)?(VM-(?:50|100|200|300|500|700|1000-HV)|VM-SERIES-\d{1,2})', description, re.I)
        if match:
            described.append(match.group(1).upper())
    descriptions = sorted(set(described))
    capacity_model = runtime_model
    if capacity_model == 'unresolved' and len(descriptions) == 1:
        capacity_model = capacity(descriptions[0])[0]
    if len(descriptions) > 1 or (runtime_model != 'unresolved' and descriptions and descriptions != [runtime]):
        conflicts.append('Runtime capacity and licence description disagree; preserve both and confirm the applied deployment profile.')
        if runtime and descriptions and any(capacity(x)[0] != runtime_model for x in descriptions):
            capacity_model = 'conflicting'
        notes.append('Older PAYG releases can report a different model in request license info; runtime and licence output are separate observations.')
    if virtual and not runtime:
        notes.append('Runtime vm-license is unavailable; a PA-VM feature row alone does not identify fixed or flexible capacity.')
    hints = []
    serial = clean(system.get('serial')).upper()
    placeholder = len(set(serial)) < 2 or bool(re.search(r'X{4}|UNKNOWN|REDACT|EXAMPLE|MASKED', serial))
    if virtual and not placeholder and re.fullmatch(r'\d{15}', serial):
        hints.append({'channel': 'BYOL', 'basis': 'documented 15-digit numeric serial format'})
    elif virtual and not placeholder and re.fullmatch(r'[A-Z0-9]{15}', serial) and re.search('[A-Z]', serial) and re.search('[0-9]', serial):
        hints.append({'channel': 'PAYG', 'basis': 'documented 15-character alphanumeric serial format'})
    cpuid = clean(system.get('vm-cpuid')).upper()
    if virtual and re.fullmatch(r'AWSMP:[A-Z0-9:-]+', cpuid):
        hints.append({'channel': 'PAYG', 'basis': 'documented AWSMP CPU-ID format'})
    channels = {x['channel'] for x in hints}
    channel = next(iter(channels)) if len(channels) == 1 else 'conflicting' if len(channels) > 1 else 'unresolved'
    if len(channels) > 1:
        conflicts.append('Serial and CPU-ID purchasing-channel evidence conflict; BYOL/PAYG remains unresolved.')
    terms = []
    for row in records:
        term = licence_term(row, today)
        perpetual = clean(row.get('expires')).lower() in ('never', 'perpetual')
        terms.append('no expiry reported (explicit perpetual record)' if perpetual and term == 'valid' else term)
        if perpetual and licence_expired(row, today):
            conflicts.append('A capacity record says Never/perpetual and also reports expiry; licence term requires review.')
    capacity_term = 'not available in this inventory' if not terms else 'valid capacity record present' if 'valid' in terms else 'no expiry reported (explicit perpetual record)' if any(t.startswith('no expiry') for t in terms) else 'unknown' if 'unknown' in terms else 'expired capacity records'
    if any('Never/perpetual' in x for x in conflicts):
        capacity_term = 'conflicting capacity term'
    lifecycle = 'not applicable to hardware' if hardware else 'applicability unverified'
    if virtual and capacity_model == 'flexible':
        lifecycle = 'legacy fixed-model notice not established for flexible capacity'
    elif virtual and capacity_model == 'fixed' and not conflicts:
        lifecycle = ('PAYG-format evidence only; legacy notice applicability unverified until deployment/channel is confirmed' if channel == 'PAYG' else
                     'legacy fixed-model notice may apply; contract/renewal coverage unverified' if channel == 'BYOL' else
                     'fixed-model notice applicability unverified; purchasing channel unresolved')
    support = [row.get('feature') for row in licence_rows if (licence_feature(row) or {}).get('kind') == 'support' and not (licence_feature(row) or {}).get('candidate') and licence_term(row, today) == 'valid']
    return {'platform': kind, 'model': model, 'observed': observed, 'capacity_model': capacity_model if virtual else 'not applicable',
            'runtime_capacity': runtime, 'licence_capacity_descriptions': descriptions, 'capacity_term': capacity_term if virtual else 'not applicable',
            'purchasing_channel':'unverified' if virtual else 'not applicable', 'channel_format_match':channel if virtual else 'not applicable', 'channel_evidence': hints,
            'channel_confidence': 'documented format evidence; purchase and payment unverified' if hints else 'unverified',
            'fixed_model_lifecycle': lifecycle, 'hardware_policy': hardware_policy(model) if hardware else None,
            'support': 'valid support record: ' + ', '.join(support) if support else 'valid support not established from this inventory',
            'conflicts': conflicts, 'notes': notes, 'reference_date': platforms()['researched_at'], 'sources': platforms()['sources']}


def licence_covers(i):
    out = set()
    for child in (licence_by_id(i) or {}).get('covers', []):
        out.add(child)
        out.update(licence_covers(child))
    return out


class LicenceSet(set):
    """Usable ids, with entitlement and uncertainty preserved for callers that need them."""
    pass


def valid_licences(lic, today):
    """Usable ids; .entitled survives a missing prerequisite, .uncertain never grants anything."""
    if not lic:
        return None
    full = LicenceSet()
    full.entitled, full.uncertain, full.grants = set(), set(), {}
    for row in lic:
        f = licence_feature(row)
        if not f:
            if (row.get('feature') or '').strip().lower() == 'gateway':
                full.uncertain.update(('globalprotect', 'prisma_access_agent'))
            continue
        ids = {f['id']} | licence_covers(f['id'])
        if f.get('unknown_grant_scope') and licence_term(row, today) != 'expired':
            full.uncertain.update(x['id'] for x in licences()['features'] if x.get('kind') in ('', 'tenant', 'capability'))
        if f.get('candidate') or licence_term(row, today) == 'unknown':
            full.uncertain.update(ids)
        elif licence_term(row, today) == 'valid':
            full.entitled.update(ids)
            for i in ids:
                full.grants.setdefault(i, []).append({'source': f['id'], 'feature': row.get('feature'),
                                                      'type': licence_type(row), 'expires': row.get('expires')})
    # A dependency controls readiness, never whether the purchased entitlement exists.
    # Independent valid paths remain usable even if another source has a missing prerequisite.
    for _ in range(len(full.entitled) + 1):
        before = set(full)
        for i in sorted(full.entitled):
            own = licence_by_id(i)
            if any(not set(q) & full for q in own.get('requires', [])):
                continue
            for grant in full.grants[i]:
                source = licence_by_id(grant['source'])
                if source.get('deployment_scope', '').startswith('Prisma Access'):
                    continue
                if all(set(q) & full for q in source.get('requires', [])):
                    full.add(i)
                    break
        if before == full:
            break
    return full


def licence_readiness(f, valid, system):
    """Readiness limits are not entitlement revocation or proof of enforcement."""
    notes = []
    state = 'licence prerequisites present' if f.get('requires') else 'no additional licence prerequisite'
    if f['id'] not in valid and f['id'] in valid.entitled:
        notes.append('prerequisite or enforcement-point scope not established by this inventory')
        state = 'prerequisite unverified'
    for q in f.get('requires', []):
        if not set(q) & valid.entitled:
            notes.append('requires ' + ' or '.join(licence_by_id(i)['name'] for i in q) + '; not found in this file')
    def version(v):
        m = re.match(r'^(\d+)\.(\d+)(?:\.(\d+))?(?:-h(\d+))?', v or '')
        return tuple(int(x or 0) for x in m.groups()) if m else None
    sw, minimum = version(system.get('sw-version')), version(f.get('min_pan_os'))
    if minimum:
        if sw is None:
            state = 'version unverified'
            notes.append('PAN-OS version unavailable; requires ' + f['min_pan_os'])
        elif sw < minimum:
            legacy = version(f.get('legacy_min_pan_os'))
            state = 'limited to ' + f.get('legacy_capability','EDL subset') if legacy and sw >= legacy else 'version requirement not met'
            notes.append('full feature requires PAN-OS ' + f['min_pan_os'] + ' or later')
        elif state != 'prerequisite unverified':
            state = 'version minimum met; platform/deployment unverified'
    if f['id'] == 'advanced_threat_prevention_plus':
        model = system.get('model', '')
        if model.upper() == 'PA-VM':
            capacity = platform_profile(system)['capacity_model']
            notes.append('VM runtime capacity model: ' + capacity + '; subscription allocation and supported VM platform require separate evidence.')
            if capacity == 'fixed':
                state = 'fixed VM licensing unsupported for ATP Plus'
            elif capacity in ('unresolved', 'conflicting'):
                state = 'VM licensing model unverified'
        elif not model.upper().startswith('PA-'):
            notes.append('supported PA-Series hardware or VM Flex platform must be confirmed')
    if f.get('use_note'):
        notes.append(f['use_note'])
    if f.get('capability_note'):
        notes.append(f['capability_note'])
    return {'state': state, 'notes': notes}


def licence_gate(check_id):
    """The licence a test needs (licences.json 'gates'): exact id, else the longest 'prefix.' entry. None = the test needs none."""
    g = licences().get('gates', {})
    return g.get(check_id) or max(((k, v) for k, v in g.items() if k.endswith('.') and check_id.startswith(k)), key=lambda kv: len(kv[0]),
                                  default=(None, None))[1]


def licence_offer(ids, note=''):
    """What the report shows when a test needs a licence the firewall does not hold: the licence names, the one to buy today (the current
    tier - the lower ones are end of sale), what it adds in plain words and its Palo Alto page. Descriptive use of the vendor names only."""
    reg = licences()
    names = reg.get('names', {})
    rec = (reg.get('recommend') or {}).get(ids[0]) if len(ids) == 1 else None
    f = licence_by_id(rec or ids[0]) or {}
    return dict(needs=[names.get(i, i) for i in ids], recommend=f.get('name', ''), adds=f.get('adds', ''), page=f.get('page'),
                status_note=f.get('status_note', ''), note=note)


def licence_upgrade(i, valid):
    """The next tier of a held licence the firewall does not have (licences.json 'upgrades'): {to, adds, page} or None."""
    for u in licences().get('upgrades', []):
        if u['id_from'] == i and u['id_to'] not in valid:
            f = licence_by_id(u['id_to']) or {}
            return dict(recommend=f.get('name', u['id_to']), adds=u.get('adds') or f.get('adds', ''), page=f.get('page') or u.get('page'))
    return None


def revocation_hosts():
    return [(h, r['ca']) for r in data().get('revocation_hosts', []) for h in r['hosts']]


_ADV = None
_ADV_MTIME = None


def advice_data():
    """advice.json; re-read when the file changes, so a long-running server picks up new advice without a restart."""
    global _ADV, _ADV_MTIME
    import os
    path = os.path.join(os.path.dirname(__file__), 'advice.json')
    mt = os.path.getmtime(path) if os.path.exists(path) else None
    if _ADV is None or (mt is not None and mt != _ADV_MTIME):
        _ADV = json.loads(pkgutil.get_data(__package__, 'advice.json'))
        _ADV_MTIME = mt
    return _ADV


def advice(check_id, specific=None):
    """Explanation + fix advice for a check: the exact entry, else the longest 'prefix.' entry (cloud.client., licences.value. ...).
    -> {what, why, ok, steps (general), gui, cli, verify, impact, refs, frameworks, specific: {steps, cli, verify}}.
    'specific' comes from the check (real rule / group / profile names): renderers show it first ("for this firewall"); its CLI
    replaces the general placeholder CLI; verify lines are merged without repeats."""
    checks = advice_data()['checks']
    base = checks.get(check_id) or max(((k, v) for k, v in checks.items() if k.endswith('.') and check_id.startswith(k)),
                                       key=lambda kv: len(kv[0]), default=(None, {}))[1]
    out = {k: (list(v) if isinstance(v, list) else v) for k, v in base.items()}
    sp = {k: list(v) for k, v in (specific or {}).items() if v}
    if sp:
        out['specific'] = sp
        if sp.get('cli'):
            out['cli'] = sp['cli']
        seen, ver = set(), []
        for v in sp.get('verify', []) + out.get('verify', []):
            key = ' '.join(v.split('  (')[0].split()[:2])   # one line per command (the specific one, with real names, wins)
            if key not in seen:
                seen.add(key)
                ver.append(v)
        out['verify'] = ver
    out['cli_note'] = advice_data().get('cli_note', '')
    out['cli_items'] = [dict(cmd=c, **cli_kind(c)) for c in out.get('cli', [])]
    out['verify_items'] = [dict(cmd=c, **cli_kind(c)) for c in out.get('verify', [])]
    return out


# Command labels (owner 17 Oct 2026: "yes build the command labels"): every CLI line in the advice gets one label from its first word, so
# the reader sees at once what a command does to the firewall. The product never runs any of them.
CLI_KINDS = {
    'config': ('Configuration change', 'configure mode - review, then commit'),
    'operator': ('Operator action', 'changes the firewall state - run it in a change window'),
    'check': ('Read-only check', 'safe to run at any time'),
    'support': ('Support only', 'debug command - run it only with Palo Alto support (TAC)'),
    'gui': ('Web interface', 'a view or filter in the web interface'),
}
NEVER_RUN = 'This report never runs a command on the firewall - your administrator decides and runs each one.'


def cli_kind(line):
    """'set ...' -> config; 'request ...' / 'clear ...' -> operator (read-only request ... info / status -> check); 'show' / 'test' / 'less' /
    'ping' -> check; 'debug' -> support; 'Monitor > ...' and other web-interface paths -> gui."""
    s = re.sub(r'^\s*(>|#|\$)\s*', '', line or '').strip()
    w = (s.split() or [''])[0].lower()
    if s.lower().startswith('only with administrator authorization'):
        k = 'operator'
    elif w in ('set', 'delete', 'move', 'rename', 'edit', 'clone', 'override', 'commit', 'configure', 'load', 'save'):
        k = 'config'
    elif w == 'request' and re.search(r'\b(info|status|show|check)\b', s.split('(')[0], re.I) and not re.search(r'\b(fetch|install|download|restart|new-master-key|upgrade)\b', s, re.I):
        k = 'check'
    elif w in ('request', 'clear', 'reset'):
        k = 'operator'
    elif w == 'debug':
        k = 'support'
    elif w in ('show', 'test', 'less', 'tail', 'grep', 'ping', 'traceroute', 'find', 'view'):
        k = 'check'
    elif '>' in s or w in ('monitor', 'acc', 'device', 'network', 'objects', 'policies', 'from', 'https://<public-address>/'):
        k = 'gui'
    else:
        k = 'check' if not re.match(r'^(set|delete)\b', s) else 'config'
    label, hint = CLI_KINDS[k]
    return dict(kind=k, label=label, hint=hint)
