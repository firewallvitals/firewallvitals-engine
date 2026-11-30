"""Compare captured destination-service ports with captured application defaults."""
import re


def members(node, path):
    return [(e.text or '').strip() for e in node.findall(path + '/member') if (e.text or '').strip()]


def catalogue(root):
    """Retain only port, container and predefined-service fields from this input."""
    return dict(
        applications={e.get('name'): members(e, 'default/extended-port') or members(e, 'default/port')
                      for e in root.findall('application/entry') if e.get('name')},
        containers={e.get('name'): members(e, 'functions')
                    for e in root.findall('application-container/entry') if e.get('name')},
        services={e.get('name'): {p.tag: p.findtext('port') or '' for p in e.findall('protocol/*')}
                  for e in root.findall('service/entry') if e.get('name')})


def intervals(value):
    out = []
    for part in str(value).split(','):
        match = re.fullmatch(r'\s*([0-9]+)(?:\s*-\s*([0-9]+))?\s*', part)
        if not match:
            return None
        lo, hi = int(match[1]), int(match[2] or match[1])
        if not 1 <= lo <= hi <= 65535:
            return None
        out.append((lo, hi))
    merged = []
    for lo, hi in sorted(out):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(hi, merged[-1][1]))
        else:
            merged.append((lo, hi))
    return merged


def subtract(allowed, defaults):
    remaining = list(allowed)
    for low, high in defaults:
        next_ranges = []
        for lo, hi in remaining:
            if high < lo or low > hi:
                next_ranges.append((lo, hi))
            else:
                if lo < low:
                    next_ranges.append((lo, low - 1))
                if hi > high:
                    next_ranges.append((high + 1, hi))
        remaining = next_ranges
    return remaining


def port_text(ranges):
    return ','.join(str(lo) if lo == hi else f'{lo}-{hi}' for lo, hi in ranges)


def defaults_by_protocol(definitions):
    known, dynamic = {}, set()
    if not definitions:
        return None
    for definition in definitions:
        parts = definition.split('/')
        if len(parts) not in (2, 3) or parts[0] not in ('tcp', 'udp') or (len(parts) == 3 and parts[2] not in ('secure', 'cleartext')):
            return None
        parsed = intervals(parts[1])
        if parsed is None:
            # Dynamic/default expressions cannot establish a fixed port boundary.
            dynamic.add(parts[0])
        else:
            known.setdefault(parts[0], []).extend(parsed)
    return known, dynamic


def assess(root, rules, captured=None):
    captured = captured or {}
    vs = root.find('devices/entry/vsys/entry')
    objects = {}
    for kind in ('application', 'application-group', 'application-filter', 'service', 'service-group'):
        objects[kind] = {e.get('name'): e for base in (root.find('shared'), vs) if base is not None
                         for e in base.findall(kind + '/entry')}
    pre_apps = captured.get('applications', {})
    containers = captured.get('containers', {})
    pre_services = captured.get('services', {})
    findings, unresolved, checked = [], [], []
    remaining = [10000]

    def applications(name, seen=()):
        remaining[0] -= 1
        if remaining[0] < 0:
            return {}, [name + ' (application expansion limit)']
        if name in seen or len(seen) >= 32:
            return {}, [name + ' (application group cycle or depth limit)']
        local = objects['application'].get(name)
        if local is not None:
            return {name: members(local, 'default/extended-port') or members(local, 'default/port')}, []
        group = objects['application-group'].get(name)
        if group is not None:
            children = members(group, 'members')
        elif name in objects['application-filter']:
            return {}, [name + ' (application filter)']
        elif name in pre_apps:
            return {name: pre_apps[name]}, []
        elif name in containers:
            children = containers[name]
        else:
            return {}, [name + ' (application definition)']
        found, missing = {}, []
        if not children:
            return {}, [name + ' (empty application group)']
        for child in children:
            child_apps, child_missing = applications(child, seen + (name,))
            found.update(child_apps)
            missing.extend(child_missing)
            if len(found) + len(missing) > 10000:
                return {}, [name + ' (application expansion limit)']
        return found, missing

    def services(name, seen=()):
        remaining[0] -= 1
        if remaining[0] < 0:
            return [], [name + ' (service expansion limit)']
        if name == 'any':
            return [('Any', {})], []
        if name == 'application-default':
            return [], []
        if name in seen or len(seen) >= 32:
            return [], [name + ' (service group cycle or depth limit)']
        entry = objects['service'].get(name)
        if entry is not None:
            return [(name, {p.tag: p.findtext('port') or '' for p in entry.findall('protocol/*')})], []
        group = objects['service-group'].get(name)
        if group is not None:
            found, missing = [], []
            children = members(group, 'members')
            if not children:
                return [], [name + ' (empty service group)']
            for child in children:
                hit, absent = services(child, seen + (name,))
                found.extend(hit)
                missing.extend(absent)
                if len(found) + len(missing) > 10000:
                    return [], [name + ' (service expansion limit)']
            return found, missing
        if name in pre_services:
            return [(name, pre_services[name])], []
        return [], [name + ' (service definition)']

    for rule in rules:
        remaining[0] = 10000
        refs, svc_refs = members(rule, 'application'), members(rule, 'service')
        if 'any' in refs:
            continue
        name = rule.get('name') or 'Unnamed rule'
        if svc_refs == ['application-default']:
            checked.append(name)
            continue
        if not refs or not svc_refs:
            unresolved.append(dict(rule=name, reason='application or service field absent'))
            continue
        apps, missing, resolved = {}, [], []
        for ref in svc_refs:
            hit, absent = services(ref)
            resolved.extend(hit)
            missing.extend(absent)
        if any(svc == 'Any' for svc, _ in resolved):
            findings.append(dict(rule=name, application=', '.join(refs), service='Any', defaults='Application defaults', extra='All ports', kind='any'))
            checked.append(name)
            continue
        for ref in refs:
            hit, absent = applications(ref)
            apps.update(hit)
            missing.extend(absent)
        for app, definitions in sorted(apps.items()):
            parsed = defaults_by_protocol(definitions)
            if parsed is None:
                missing.append(app + ' (fixed application ports)')
                continue
            known, dynamic = parsed
            for svc, protocols in sorted(set((n, tuple(sorted(p.items()))) for n, p in resolved)):
                if not protocols:
                    missing.append(svc + ' (service protocol/ports)')
                for protocol, value in protocols:
                    ports = intervals(value)
                    if protocol not in ('tcp', 'udp') or ports is None or protocol in dynamic:
                        missing.append(app + '/' + svc + ' (dynamic or unsupported port definition)')
                        continue
                    extra = subtract(ports, known.get(protocol, []))
                    if extra:
                        findings.append(dict(rule=name, application=app, service=svc,
                                             defaults='; '.join(definitions), extra=protocol.upper() + '/' + port_text(extra), kind='ports'))
        if missing:
            unresolved.append(dict(rule=name, reason='; '.join(sorted(set(missing)))))
        else:
            checked.append(name)
    return dict(findings=findings, unresolved=unresolved, checked_rules=checked,
                comparison='Configured destination ports per application and transport; encrypted/cleartext enforcement and actual traffic are separate.')
