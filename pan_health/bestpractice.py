"""Palo Alto firewall best-practice analysis (moved here from the platform's pan_bp_audit_v1.py on 17 Oct 2026, unchanged checks).

A checklist of best practices evaluated against a PAN-OS configuration (XML) - it needs nothing but the configuration, so it runs on any
firewall's export or tech support file. Statuses: pass / partial / fail (scored), info (shown, not scored), manual (cannot be read from a
config), untested (the source does not hold what the check needs - shown as NOT TESTED, not scored; 18 Oct 2026: never a verdict on
contents the engine cannot see), review (an owner decision, not a fault: what the site needs decides - shown as REVIEW, not scored; 1.7.4, owner:
"Each firewall has unique requirements when it comes to management ... mark it for them to review, not fail it. Also explain the potential
risks"). Score = weighted share of passed checks (critical 4, high 3, medium 2, low 1; partial counts half).
Audit(config_root_or_path, internet_zones=[...], predefined_url=..., content_version=...).run() -> list of dicts; score(results) -> 0-100.
"""
import ipaddress
import json
import pkgutil
import re
from pathlib import Path
import xml.etree.ElementTree as ET

WEIGHT = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
INTERNET_ZONE = re.compile(r'untrust|internet|outside|wan|external|isp', re.I)
URL_MALICIOUS = ['command-and-control', 'malware', 'phishing', 'ransomware']
URL_SUSPICIOUS = ['grayware', 'dynamic-dns', 'newly-registered-domain', 'compromised-website', 'parked', 'questionable', 'encrypted-dns']
URL_DETECTION = ('browser-runtime-attack', 'real-time-detection')  # Vendor recommendation: Alert, not mandatory Block.
URL_ACTIONS = ('block', 'alert', 'allow', 'continue', 'override', 'none')
RISKY_FILES = ['bat', 'chm', 'class', 'cpl', 'dll', 'exe', 'hlp', 'hta', 'jar', 'msi', 'ocx', 'pif', 'scr', 'torrent', 'vbe', 'wsf', 'lnk',
               'ps1', 'iso', 'img', 'vhd', 'vhdx', 'msix', 'js', 'vbs', 'PE']


def m(e, tag):
    return [x.text for x in e.findall(tag + '/member')] if e is not None else []


def q(name):
    """A name as the PAN-OS CLI needs it (quotes around names with spaces)."""
    name = str(name or '')
    return f'"{name}"' if re.search(r'[\s"]', name) or not name else name


LOG_KINDS = {'threat': ('virus', 'spyware', 'vulnerability', 'file-blocking'), 'url': ('url-filtering',), 'wildfire': ('wildfire-analysis',),
             'data': ('data-filtering',)}   # log type -> the security profiles whose matches create it (1.8.1)


# --- 1.9.0: the running-config audit folded in (owner 18 Oct 2026: "yes fold fwaudit into the engine"; built first as fwaudit.py by the
# firewall-fix sessions). Generic: every statement comes from the configuration (plus logs where the input has them).
RISKY_APPS = {'ssh', 'telnet', 'ms-rdp', 'vnc', 'mysql', 'postgres', 'mssql-db', 'ms-sql', 'oracle', 'mongodb', 'redis', 'ms-ds-smb', 'netbios-ss',
              'ldap', 'snmp', 'unknown-tcp', 'unknown-udp', 'synology-dsm', 'synology-cloudstation', 'vmware', 'ipmi', 'proxmox', 'webmin',
              'winrm', 'ftp', 'tftp', 'rsync', 'elasticsearch', 'memcached', 'docker', 'kubernetes', 'any',
              'teamviewer', 'anydesk', 'splashtop', 'rustdesk', 'logmein', 'screenconnect', 'connectwise-control'}   # admin / data access, not a public service
# remote-access VPN protocols: not web (1.9.1 - a WireGuard server was counted as "web / mail only"); open to the internet they are often
# the site's own VPN on purpose - REVIEW, the owner decides; they must be patched and use keys / MFA
REMOTE_APPS = {'wireguard', 'openvpn', 'ipsec', 'ike', 'ipsec-esp', 'ipsec-esp-udp', 'l2tp', 'pptp', 'softether', 'openconnect', 'zerotier'}
# never publish these even to a source list - long records of critical flaws (BlueKeep / EternalBlue class) and password guessing
NEVER_PUBLISH = {'ms-rdp', 'rdp', 'ms-ds-smb', 'netbios-ss', 'telnet'}
WEAK_CRYPTO = {'des', '3des', 'md5', 'sha1', 'group1', 'group2', 'group5'}
# admin / data ports: a rule that allows ssl / web-browsing on one of these is an admin console or a data service, whatever its object is
# called (18 Oct 2026: a mail-gateway console on 8006 was allowed as 'ssl' on a custom service)
RISKY_PORTS = {21: 'ftp', 22: 'ssh', 23: 'telnet', 69: 'tftp', 161: 'snmp', 389: 'ldap', 445: 'smb', 623: 'ipmi', 636: 'ldaps', 873: 'rsync',
               1433: 'mssql', 1521: 'oracle', 2375: 'docker', 2376: 'docker', 3306: 'mysql', 3389: 'rdp', 5000: 'synology-dsm', 5001: 'synology-dsm',
               5432: 'postgres', 5900: 'vnc', 5985: 'winrm', 5986: 'winrm', 6379: 'redis', 6443: 'kubernetes', 8006: 'proxmox', 8443: 'admin-https',
               9200: 'elasticsearch', 10000: 'webmin', 11211: 'memcached', 27017: 'mongodb'}


def service_ports(root, names, depth=0):
    """Service / service-group names -> {(port, label)} for the RISKY_PORTS they open (tcp / udp ports, lists and ranges)."""
    o = _objects(root)
    svc, grp = o['service'], o['service-group']
    out = set()
    for n in names:
        if n in grp and depth < 6:
            out |= service_ports(root, m(grp[n], 'members'), depth + 1)
        elif n in svc:
            for pr in ('tcp', 'udp'):
                for part in (svc[n].findtext(f'protocol/{pr}/port') or '').split(','):
                    a, _, b = part.strip().partition('-')
                    if a.isdigit():
                        lo, hi = int(a), int(b) if b.isdigit() else int(a)
                        out |= {(pt, RISKY_PORTS[pt]) for pt in RISKY_PORTS if lo <= pt <= hi and hi - lo < 1000}
    return out


_OBJ = {}


def objects_of(root, kind):
    """Object entries of one kind where objects live - shared and each vsys - never other entries that share the tag (1.9.1, live run 18 Oct:
    the service routes under Device > Setup > Services (deviceconfig/system/route/service/entry) were counted as unused service objects)."""
    return list(root.iterfind(f'shared/{kind}/entry')) + list(root.iterfind(f'devices/entry/vsys/entry/{kind}/entry'))


def _objects(root):
    """Address, address-group, service and service-group entries by name - built once per configuration (the published-services map asks
    for them for every NAT x rule pair; a big rulebase in the visitor's browser must not rebuild them each time)."""
    from .scope import require_single
    require_single(root)
    if _OBJ.get('root') is not root:
        _OBJ.clear()
        _OBJ.update(root=root, tables={t: {e.get('name'): e for e in objects_of(root, t)} for t in ('address', 'address-group', 'service', 'service-group')})
    return _OBJ['tables']


def addr_values(root, names, depth=0):
    """Address / address-group names -> their values (groups expanded, static members; vsys and shared); unknown names stay as names."""
    o = _objects(root)
    addr, grp = o['address'], o['address-group']
    out = set()
    for n in names:
        if n in addr:
            e = addr[n]
            v = (e.findtext('ip-netmask') or e.findtext('ip-range') or e.findtext('fqdn') or n).strip()
            out.add(v[:-3] if v.endswith('/32') else v)
        elif n in grp and depth < 6:
            out |= addr_values(root, m(grp[n], 'static'), depth + 1)
        else:
            out.add(n)
    return out


def source_breadth(rule, root):
    """(3, 'any internet address') / (2, 'whole countries (ZA, GB)') / (1, 'listed sources (...)') for a rule's source."""
    srcs = m(rule, 'source')
    if 'any' in srcs or rule.findtext('negate-source') == 'yes':
        return 3, 'any internet address' if 'any' in srcs else 'any address except the listed ones (negated source)'
    o = _objects(root)
    names = set(o['address']) | set(o['address-group'])
    cc = [x for x in srcs if re.fullmatch(r'[A-Z]{2}', x or '') and x not in names]
    if cc:
        return 2, 'whole countries (' + ', '.join(cc) + ')'
    return 1, 'listed sources (' + ', '.join(srcs)[:80] + ')'


def route_zone(root, value):
    """Zone a destination address is routed to (connected interface subnets, then static routes - longest prefix; an interface route or
    a next hop inside a connected subnet), or None when it cannot be told (FQDN, range, dynamic routing only)."""
    import ipaddress
    try:
        ip = ipaddress.ip_address(str(value).split('/')[0])
    except ValueError:
        return None
    zone_of = {i: z.get('name') for z in root.iterfind('.//vsys/entry/zone/entry') for i in m(z, 'network/layer3') + m(z, 'network/tunnel')}
    nets = []
    for i in root.iterfind('.//network/interface//entry'):
        l3 = i.find('layer3') if i.find('layer3') is not None else i
        for a in l3.iterfind('ip/entry'):
            for v in addr_values(root, [a.get('name') or '']):
                try:
                    nets.append((ipaddress.ip_interface(v).network, i.get('name')))
                except ValueError:
                    pass
    def connected(x):
        hit = [(n, i) for n, i in nets if x in n]
        return max(hit, key=lambda t: t[0].prefixlen) if hit else None
    best = connected(ip)
    for r in root.iterfind('.//routing-table/ip/static-route/entry'):
        try:
            dest = ipaddress.ip_network((r.findtext('destination') or '').strip(), strict=False)
        except ValueError:
            continue
        if ip not in dest or (best and best[0].prefixlen >= dest.prefixlen):
            continue
        iface = (r.findtext('interface') or '').strip()
        if not iface:
            try:
                nh = connected(ipaddress.ip_address((r.findtext('nexthop/ip-address') or '').strip()))
            except ValueError:
                nh = None
            iface = nh[1] if nh else ''
        if iface:
            best = (dest, iface)
    # only a connected subnet or a specific route tells where the server is - the default route alone is a guess (internal routes may be
    # learnt dynamically, or the NAT may translate to a public address the firewall does not front) (1.9.1)
    return zone_of.get(best[1]) if best and best[0].prefixlen > 0 else None


def published(root, internet=None):
    """Published services: every enabled inbound destination NAT (from an internet-facing zone, translated address set) with the enabled allow
    rules from the internet whose destination reaches its public or internal address (groups expanded). -> [{nat, public, internal, rules:
    [{rule, sources, breadth, who, apps, risky, profiles, position}]}]. Limit: zones of the translated address are not routed; destinations are
    compared by value, so a rule to 'any' is not counted here."""
    internet = set(internet or internet_facing_zones(root))
    vs = root.find('.//devices/entry/vsys/entry')
    if vs is None:
        return []
    rules = [r for r in vs.findall('rulebase/security/rules/entry')]
    pos = {r.get('name'): i for i, r in enumerate(rules, 1)}
    inbound = [r for r in rules if r.findtext('disabled') != 'yes' and r.findtext('action') == 'allow' and (set(m(r, 'from')) & internet or 'any' in m(r, 'from'))]
    out = []
    for n in vs.findall('rulebase/nat/rules/entry'):
        to_ = (n.findtext('destination-translation/translated-address') or '').strip()
        if n.findtext('disabled') == 'yes' or not to_ or not (set(m(n, 'from')) & internet or 'any' in m(n, 'from')):
            continue
        pub = m(n, 'destination')
        want = (addr_values(root, pub) | addr_values(root, [to_])) - {'any'}
        hits = []
        for r in inbound:
            if not (addr_values(root, m(r, 'destination')) & want):
                continue
            b, who = source_breadth(r, root)
            apps = sorted(rule_apps(r, app_groups(root)))
            risky = sorted(a for a in apps if a.lower() in RISKY_APPS) or (['any'] if 'any' in apps else [])
            risky += sorted(f"{lbl} (port {pt})" for pt, lbl in service_ports(root, m(r, 'service')))   # admin console on a custom port
            remote = sorted(a for a in apps if a.lower() in REMOTE_APPS)
            never = sorted({a for a in apps if a.lower() in NEVER_PUBLISH} | {x for x in risky if x.split(' ')[0] in ('rdp', 'smb', 'telnet')})
            hits.append(dict(rule=r.get('name'), position=pos[r.get('name')], sources=m(r, 'source'), breadth=b, who=who, apps=apps, risky=risky, to=m(r, 'to'),
                             remote=remote, never=never, mail='smtp' in apps or ('any' not in apps and any(pt == 25 for pt, _ in service_ports(root, m(r, 'service')))),
                             services=m(r, 'service'), application_references=m(r, 'application'), profiles=r.find('profile-setting') is not None))
        out.append(dict(nat=n.get('name'), public=pub, public_values=sorted(addr_values(root, pub)), internal=to_, service=(n.findtext('service') or 'any').strip(),
                        nat_from=m(n, 'from'), nat_source=m(n, 'source'),
                        zone=route_zone(root, sorted(addr_values(root, [to_]))[0]) if addr_values(root, [to_]) else None,
                        internal_value=sorted(addr_values(root, [to_]))[0] if addr_values(root, [to_]) else to_, rules=hits))
    return out


def log_destinations(root):
    """Where the log-forwarding profiles can deliver. 'Panorama' in a match list means Panorama, or the Strata Logging Service when cloud
    forwarding is on; syslog / HTTP / email need a server profile that exists. -> {'profiles': {name: [working targets]}, 'why': text}
    (17 Oct 2026, first unknown firewall: every rule forwarded to 'Panorama', but no Panorama and cloud forwarding off - logs went nowhere.)"""
    dc = root.find('.//devices/entry/deviceconfig')
    pano = dc is not None and any((e.text or '').strip() for e in dc.iterfind('system/panorama//panorama-server')) \
        or dc is not None and any((e.text or '').strip() for e in dc.iterfind('system/panorama-server'))
    sls = dc is not None and (dc.findtext('setting/logging/logging-service-forwarding/enable') or 'no') == 'yes'
    server_defs = {k: {e.get('name'): e for e in root.findall(f'shared/log-settings/{k}/entry')+root.findall(f'devices/entry/vsys/entry/log-settings/{k}/entry')} for k in ('syslog', 'http', 'email', 'snmptrap')}
    server_field = {'syslog': 'server', 'http': 'address', 'email': 'gateway', 'snmptrap': 'manager'}
    have = {k: {n for n,e in defs.items() if any((s.findtext(server_field[k]) or '').strip() for s in e.findall('server/entry'))}
            for k,defs in server_defs.items()}

    def targets(ml):
        ok = set()
        if (ml.findtext('send-to-panorama') or 'no') == 'yes' and (pano or sls):
            ok.add('Panorama' if pano else 'Strata Logging Service')
        for k, tag in (('syslog', 'send-syslog'), ('http', 'send-http'), ('email', 'send-email'), ('snmptrap', 'send-snmptrap')):
            ok |= {f'{k} {x}' for x in m(ml, tag) if x in have[k]}
        return ok
    out, by_type, where = {}, {}, {}
    for p in root.findall('shared/log-settings/profiles/entry')+root.findall('devices/entry/vsys/entry/log-settings/profiles/entry'):
        out[p.get('name')] = sorted(set().union(*[targets(ml) for ml in p.iterfind('match-list/entry')]))
        # per log type (1.8.1, firewall-fix lesson 18 Oct 2026: a profile sent traffic / threat / url but not wildfire - every check was OK
        # while the WildFire verdict logs stayed on the firewall): {type: {'targets': [...], 'lines': [match-list names], 'filter': text}}
        # scope.select orders shared before local; replace the whole selected
        # definition, never union a shadowed shared profile's types or filters.
        t = by_type[p.get('name')] = {}
        for ml in p.iterfind('match-list/entry'):
            k = (ml.findtext('log-type') or '').strip()
            if k:
                x = t.setdefault(k, {'targets': set(), 'lines': [], 'filters': []})
                x['targets'] |= targets(ml)
                x['lines'].append(ml.get('name'))
                f = (ml.findtext('filter') or 'All Logs').strip()
                if f != 'All Logs':
                    x['filters'].append(f)
        where[p.get('name')] = 'shared' if any(p is e for e in root.iterfind('shared/log-settings/profiles/entry')) else 'vsys'
    by_type = {p: {k: {**v, 'targets': sorted(v['targets'])} for k, v in t.items()} for p, t in by_type.items()}
    # Device > Log Settings (system, configuration, GlobalProtect, User-ID, HIP): where each log type really goes (18 Oct 2026: a
    # match list that sends to Panorama with no Panorama and cloud logging off was counted as forwarded)
    shared = {}
    for c in _kids(root.find('shared/log-settings')):
        if c.tag in ('system', 'config', 'globalprotect', 'userid', 'hipmatch', 'iptag', 'correlation') and c.find('match-list') is not None:
            shared[c.tag] = sorted(set().union(*[targets(ml) for ml in c.iterfind('match-list/entry')]))
    why = ', '.join(x for x in ('Panorama' if pano else '', 'Strata Logging Service' if sls else '',
                                f"{len(have['syslog'])} syslog profile(s)" if have['syslog'] else '') if x) or \
        'no Panorama, cloud logging off, no syslog / HTTP / email server profiles'
    eal = dc is not None and (dc.findtext('setting/logging/enhanced-application-logging/enable') or 'no') == 'yes'
    paths = []
    for family in ('security', 'decryption'):
        for rule in root.iterfind('.//rulebase/'+family+'/rules/entry'):
            if rule.findtext('disabled') != 'yes' and rule.findtext('log-setting'):
                name = rule.findtext('log-setting').strip()
                paths.append(dict(kind=family, rule=rule.get('name'), profile=name, targets=out.get(name, []),
                                  resolution='resolved' if out.get(name) else 'destination unresolved'))
    paths += [dict(kind='device log', log_type=k, targets=v, resolution='resolved' if v else 'destination unresolved') for k,v in shared.items()]
    return {'profiles': out, 'by_type': by_type, 'where': where, 'shared': shared, 'panorama': pano, 'cloud': sls, 'enhanced_app_logging': eal,
            'used_paths': paths, 'unused_profiles': sorted(set(out)-{x['profile'] for x in paths if x.get('profile')}),
            'server_definitions': {k: sorted(v) for k,v in server_defs.items() if v},
            'servers': {k: sorted(v) for k, v in have.items() if v}, 'why': why}


def setting(node, path, low=None, high=None):
    """Explicit source state; defaults require a separate release/context contract."""
    e = node.find(path) if node is not None else None
    value = (e.text or '').strip() if e is not None else None
    state = 'absent' if e is None else 'empty' if not value else 'explicit'
    parsed = None
    if value and low is not None:
        if re.fullmatch(r'[0-9]+', value):
            parsed = int(value)
        if parsed is None or parsed < low or high is not None and parsed > high:
            state, parsed = 'invalid', None
    return dict(value=value, state=state, parsed=parsed)


def ntp_configuration(root):
    rows=[]
    parent=root.find('.//deviceconfig/system/ntp-servers')
    for e in list(parent) if parent is not None else []:
        address=setting(e,'ntp-server-address')
        auth=e.find('authentication-type')
        methods=[x.tag for x in auth] if auth is not None else []
        method=methods[0] if len(methods)==1 and methods[0] in ('none','autokey','symmetric-key') else None
        auth_state='absent' if auth is None else 'explicit' if method else 'unresolved'
        facts=dict(slot=e.tag,address=address,method=method,authentication_state=auth_state)
        if method=='symmetric-key':
            sym=auth.find('symmetric-key');alg=sym.find('algorithm');choices=[x.tag for x in alg] if alg is not None else []
            facts['key_id']=setting(sym,'key-id',1,65534)
            facts['algorithm']=choices[0] if len(choices)==1 and choices[0] in ('md5','sha1') else None
            key=alg.find('.//authentication-key') if alg is not None else None
            value=(key.text or '').strip() if key is not None else ''
            facts['key_presence']='redacted' if value.startswith(('PH_REDACTED_','[REDACTED','[removed:')) else 'present' if value else 'empty' if key is not None else 'not recorded'
            facts['completeness']='recorded' if facts['key_id']['state']=='explicit' and facts['algorithm'] and value else 'incomplete source evidence'
        rows.append(facts)
    return rows


def service_route_configuration(root):
    route=root.find('.//deviceconfig/system/route')
    rows=[]
    def walk(e,path):
        here=path+'/'+e.tag+("[@name="+repr(e.get('name'))+"]" if e.get('name') else '')
        if not len(e):rows.append(dict(path=here,value=(e.text or '').strip(),state='explicit' if (e.text or '').strip() else 'empty'))
        for c in e:walk(c,here)
    if route is not None:walk(route,'deviceconfig/system')
    return dict(settings=rows,selection='Captured per-service/destination/default/address-family settings; effective connectivity is not assessed.')


def internet_zone_candidates(root, extra=()):
    """Zones that face the internet: the site's configured zones, the generic name match, and (any naming) the zones of the interfaces
    that carry a default route - static 0.0.0.0/0 by interface or by a next hop inside an interface subnet, virtual or logical routers,
    and DHCP / PPPoE client interfaces (17 Oct 2026, first unknown firewalls: zone names alone do not tell)."""
    import ipaddress
    zone_of = {i: z.get('name') for z in root.iterfind('.//vsys/entry/zone/entry') for i in m(z, 'network/layer3')}
    nets, egress = {}, set()
    for i in root.iterfind('.//network/interface//entry'):
        l3 = i.find('layer3') if i.find('layer3') is not None else i
        for a in l3.iterfind('ip/entry'):
            try:
                nets[i.get('name')] = nets.get(i.get('name'), []) + [ipaddress.ip_interface(a.get('name')).network]
            except ValueError:
                pass
        if l3.find('dhcp-client') is not None or l3.find('pppoe') is not None:
            egress.add(i.get('name'))
    for r in list(root.iterfind('.//virtual-router/entry/routing-table/ip/static-route/entry')) + \
            list(root.iterfind('.//logical-router/entry/vrf/entry/routing-table/ip/static-route/entry')):
        if (r.findtext('destination') or '') != '0.0.0.0/0':
            continue
        if r.findtext('interface'):
            egress.add(r.findtext('interface'))
        try:
            hop = ipaddress.ip_address(r.findtext('nexthop/ip-address') or r.findtext('nexthop/ipv4-address') or '')
            egress |= {n for n, ns in nets.items() if any(hop in x for x in ns)}
        except ValueError:
            pass
    zones = set(zone_of.values())
    return {z for z in zones if INTERNET_ZONE.search(z)} | set(extra or ()) | {zone_of[i] for i in egress if i in zone_of}

def internet_facing_zones(root, extra=()):
    """Only explicitly supplied site roles establish Internet direction; names/routes are candidates."""
    zones = {z.get('name') for z in root.iterfind('.//vsys/entry/zone/entry')}
    return set(extra or ()) & zones


def _remote(v):
    """True for a permitted entry that is public (remote management from the internet); private, link-local or unresolvable = False."""
    try:
        return ipaddress.ip_network(v, strict=False).is_global or ipaddress.ip_network(v, strict=False).prefixlen == 0
    except ValueError:
        return False


def _in_net(ip, net):
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


# 1.9.6 (PH-211, hub lesson 19 Oct 2026: a guest rule allowed unknown-udp - UDP 443 to messaging and phone-cloud services left that way while a
# separate rule denied quic): QUIC that App-ID does not name is unknown-udp. Palo Alto's QUIC block is two rules - application quic, and UDP
# 80 / 443 by service (Internet Gateway best practice, Create the Application Block Rules; Define Traffic to Decrypt).
BLOCK_ACTIONS = ('deny', 'drop', 'reset-client', 'reset-server', 'reset-both')


def app_groups(root):
    """{application group: [members]} from every vsys and shared (11.x 'members/member'; older lists without the wrapper)."""
    return {g.get('name'): m(g, 'members') or m(g, '.') for g in root.iterfind('.//application-group/entry')}


def rule_apps(e, groups):
    """The applications a rule names, application groups expanded (any depth, loops ignored)."""
    out, todo, seen = set(), list(m(e, 'application')), set()
    while todo:
        a = todo.pop()
        if a in seen:
            continue
        seen.add(a)
        if a in groups:
            todo += groups[a]
        else:
            out.add(a)
    return out


def via_group(e, app, groups):
    """'' when the rule names the application itself, else the application group that brings it in (first found)."""
    if app in m(e, 'application'):
        return ''
    for g in m(e, 'application'):
        todo, seen = [g], set()
        while todo:
            x = todo.pop()
            if x in seen or x not in groups:
                continue
            seen.add(x)
            if app in groups[x]:
                return g
            todo += groups[x]
    return ''


def _port_has(spec, port):
    for part in (spec or '').split(','):
        lo, _, hi = part.strip().partition('-')
        if lo.isdigit() and (int(lo) == port if not hi else hi.isdigit() and int(lo) <= port <= int(hi)):
            return True
    return False


def _udp443(root, name, seen=None):
    """True when a service (or service group) covers UDP port 443."""
    seen = seen or set()
    if name in seen:
        return False
    seen.add(name)
    for s in root.iterfind('.//service/entry'):
        if s.get('name') == name:
            return _port_has(s.findtext('protocol/udp/port'), 443)
    for g in root.iterfind('.//service-group/entry'):
        if g.get('name') == name:
            return any(_udp443(root, x, seen) for x in m(g, 'members') or m(g, '.'))
    return False


def quic_coverage(root):
    """{quic_rule, udp_rule, unknown_udp_rules}: the first enabled block rule for the application quic, the first enabled block rule by
    service on UDP 443, and the enabled allow rules that let unknown-udp through (directly or through an application group)."""
    groups = app_groups(root)
    rules = [e for e in root.iterfind('.//rulebase/security/rules/entry') if e.findtext('disabled') != 'yes']
    blocks = [e for e in rules if e.findtext('action') in BLOCK_ACTIONS]
    return dict(quic_rule=next((e.get('name') for e in blocks if 'quic' in rule_apps(e, groups)), ''),
                udp_rule=next((e.get('name') for e in blocks if any(_udp443(root, s) for s in m(e, 'service'))), ''),
                unknown_udp_rules=[e.get('name') for e in rules if e.findtext('action') == 'allow' and 'unknown-udp' in rule_apps(e, groups)])


def _kids(e):
    """Children of an element that may be missing (never rely on an element's truth value - deprecated in Python 3.12+)."""
    return list(e) if e is not None else []


_PREDEF = None
# applications the firewall itself uses (with the registry's Palo Alto cloud App-IDs): a rule that allows only these, only from the
# firewall's own addresses, carries the firewall's own traffic - security profiles are not expected there (POL-PROFILES, 1.7.1)
OWN_INFRA_APPS = {'dns', 'dns-base', 'ntp', 'ntp-base', 'ocsp', 'ssl', 'web-browsing', 'ike', 'ipsec', 'ipsec-esp', 'ipsec-esp-udp', 'ping', 'icmp',
                  'traceroute', 'google-base'}
EVIDENCE_MAX = 1500


def _predef():
    global _PREDEF
    if _PREDEF is None:
        try:
            _PREDEF = json.loads(pkgutil.get_data(__package__, 'predefined.json'))
        except (OSError, ValueError, TypeError):
            _PREDEF = {}
    return _PREDEF


def dns_ui(c):
    """A DNS Security category as the web UI shows it, config name in brackets ('Command and Control Domains [pan-dns-sec-cc]') - the UI
    never shows pan-dns-sec-* (18 Oct 2026: an administrator could not find the config names in the UI). Labels come from Palo Alto's own predefined
    tree (predefined.json, tools/predefined_scan.py)."""
    d = _predef().get('dns-security-categories', {}).get('categories', {}).get(c)
    return f"{d['label']} [{c}]" if d else c


def dns_default(c):
    """What the action 'default' means for a DNS Security category in Palo Alto's content (block / allow), '' when not carried."""
    return _predef().get('dns-security-categories', {}).get('categories', {}).get(c, {}).get('default', '')


def carried_predefined_url(content=''):
    """Palo Alto's predefined URL profiles as carried evidence (predefined.json, built by tools/predefined_scan.py from real tech support
    files and live reads) - used only when the source has no copy of its own (a configuration export, an old tech support file without
    predefined.xml). The lists change with content updates (2024 content: 'default' blocked 12 categories, from mid-2025 13 with
    compromised-website), so the observation is picked by the firewall's content version: the newest that started at or before it.
    -> ({name: {action: [categories]}}, basis text); ({}, '') when nothing is carried."""
    obs = sorted(_predef().get('url-filtering', []), key=lambda o: o['content_first'])
    if not obs:
        return {}, ''
    try:
        c = int(str(content or '').split('-')[0])
    except ValueError:
        c = None
    span = lambda o: (f"observed {o['content_first']}" + (f"-{o['content_last']}" if o['content_last'] != o['content_first'] else '')
                      + f" on PAN-OS {o['pan_os']}, {o['seen']}")
    if c is None:
        o = obs[-1]
        return o['profiles'], (f"lists as seen on real firewalls for the newest content ({span(o)}); this source holds neither a copy nor "
                               'its content version, and older content can differ')
    earlier = [o for o in obs if o['content_first'] <= c]
    o = earlier[-1] if earlier else obs[0]
    return o['profiles'], (f"lists as seen on real firewalls for content {c} ({span(o)}); this source holds no copy"
                           + ('' if earlier else " - this firewall's content is older than every observation, lists can differ"))


def vulnerability_rule_coverage(profile):
    """Resolve explicit critical/high client/server selectors in configured order."""
    blocking = {'drop', 'reset-client', 'reset-server', 'reset-both'}
    cells = {(severity, host): dict(blocking_rule=None, nonblocking=[], conditional_nonblocking=[], unresolved=[], shadowed=[])
             for severity in ('critical', 'high') for host in ('client', 'server')}
    seen = {key: set() for key in cells}
    valid_severities = {'any', 'critical', 'high', 'medium', 'low', 'informational'}
    for rule in profile.findall('rules/entry'):
        name = rule.get('name') or '[unnamed rule]'
        severities = set(m(rule, 'severity'))
        severity_known = bool(severities) and severities <= valid_severities
        host = (rule.findtext('host') or '').strip()
        host_known = host in ('any', 'client', 'server')
        actions = [child.tag for child in _kids(rule.find('action'))]
        action = actions[0] if len(actions) == 1 else None
        filters = [child for child in rule if child.tag not in ('action', 'severity', 'host', 'packet-capture')]
        names = {child.tag for child in filters}
        filter_values = [(child.tag, m(child, '.') or [(child.text or '').strip()]) for child in filters]
        selectors_known = (severity_known and host_known and len(filters) == 4 and
                           names == {'threat-name', 'category', 'cve', 'vendor-id'} and
                           all(values and all(isinstance(value, str) and value.strip() for value in values)
                               for _, values in filter_values))
        canonical = tuple(sorted((name, tuple(sorted(set(values)))) for name, values in filter_values)) if selectors_known else None
        broad = selectors_known and all(values == ['any'] for _, values in filter_values)
        for (severity, target_host), cell in cells.items():
            if cell['blocking_rule'] is not None or cell.get('terminal_rule') is not None:
                continue
            if severity_known and 'any' not in severities and severity not in severities:
                continue
            if host_known and host not in ('any', target_host):
                continue
            if canonical is not None:
                if canonical in seen[(severity, target_host)]:
                    cell['shadowed'].append(name)
                    continue
                seen[(severity, target_host)].add(canonical)
            if action in ('allow', 'alert'):
                cell['nonblocking' if broad else 'conditional_nonblocking'].append(dict(rule=name, action=action))
            elif action not in blocking:
                cell['unresolved'].append(dict(rule=name, reason='signature-default or unrecognized action'))
            if not severity_known or not host_known:
                cell['unresolved'].append(dict(rule=name, reason='severity or host selector is incomplete'))
            if broad:
                if action in blocking:
                    cell['blocking_rule'] = name
                else:
                    cell['terminal_rule'] = name
    output = []
    for (severity, host), cell in cells.items():
        output.append(dict(severity=severity, host=host, **cell))
    return dict(selectors=output, exception_count=len(profile.findall('threat-exception/entry')),
                complete=all(x['blocking_rule'] and not x['nonblocking'] and not x['conditional_nonblocking'] and not x['unresolved'] for x in output)
                         and not profile.findall('threat-exception/entry'))


class Audit:
    def __init__(self, path, internet_zones=None, predefined_url=None, predefined_basis='', content_version='', collectors=None, url_usage=None,
                 auth_events=None, mgmt_link=None, licensed=None, inbound_usage=None, vpn_state=None, site_policy=None, captured_profiles=None,
                 url_category_inventory=None, application_catalogue=None):
        """predefined_url: {name: {action: [categories]}} of Palo Alto's predefined URL profiles read from the firewall or the tech support
        file (contents are not in the configuration); without it the carried observations for content_version are used.
        collectors: the log collector connections the source holds (show logging-status: live / tech support file), None = unknown.
        url_usage: {'period': text, 'categories': {category: {rule: {'hits': n, 'devices': n}}}} from a URL log (live / platform), None = unknown.
        auth_events: {'events': [system-log events: auth-success / 'logged in via'], 'since': 'YYYY/MM/DD'} (tech support file / live), None = unknown.
        mgmt_link: link state of the MGT port ('up' / 'down') when the source holds it (show interface management), None = unknown.
        licensed: registry ids of the licences the firewall can use (tiers resolved), None = unknown (a configuration export) - the parts of
        a test that need a licence the firewall does not hold are left out of its verdict and named (1.8.0); whole tests: checks.gate."""
        self.inbound_usage = inbound_usage   # {'rules': {rule: {sessions, sources, completed, countries}}, 'basis'} from logs (1.9.0)
        self.vpn_state = vpn_state   # {IKE gateway: worst tunnel row of network.vpn_tunnels} (1.9.5) - None when the input holds no tunnel state
        self.licensed = licensed
        self.site_policy = site_policy or {}
        self.captured_profiles = captured_profiles or {}
        self.url_category_inventory = url_category_inventory or {}
        self.application_catalogue = application_catalogue or {}
        from .safety import xml_file
        self.root = path if hasattr(path, 'iter') else xml_file(Path(path))
        from .scope import require_single
        require_single(self.root)
        self.dev = self.root.find('devices/entry')
        self.vs = self.dev.find('vsys/entry')
        self.rules = self.vs.findall('rulebase/security/rules/entry')
        self.enabled = [e for e in self.rules if e.findtext('disabled') != 'yes']
        self.allow = [e for e in self.enabled if e.findtext('action') == 'allow']
        self.zones = {z.get('name'): z for z in self.vs.findall('zone/entry')}
        # Only caller-declared site roles establish direction; heuristics remain inventory.
        self.internet = internet_facing_zones(self.root, internet_zones)
        self.internet_candidates = internet_zone_candidates(self.root) - self.internet
        self.groups = {g.get('name'): g for g in self.vs.findall('profile-group/entry')}
        self.profiles = {p.tag: {e.get('name'): e for e in p.findall('entry')} for p in _kids(self.vs.find('profiles'))}
        self.addresses = {a.get('name'): a for a in self.vs.findall('address/entry')}
        self.addr_groups = {g.get('name'): g for g in self.vs.findall('address-group/entry')}
        # shared objects (Panorama pushed, multi-vsys) count too - the vsys copy wins (18 Oct 2026: a profile that is not in the vsys was
        # taken for a Palo Alto predefined one)
        sh = self.root.find('shared')
        if sh is not None:
            for p in _kids(sh.find('profiles')):
                for e in p.findall('entry'):
                    self.profiles.setdefault(p.tag, {}).setdefault(e.get('name'), e)
            for kind, into in (('profile-group', self.groups), ('address', self.addresses), ('address-group', self.addr_groups)):
                for e in sh.findall(f'{kind}/entry'):
                    into.setdefault(e.get('name'), e)
        self.predef_url, self.predef_basis = (predefined_url, predefined_basis or 'read from the firewall') if predefined_url \
            else ({}, 'Referenced predefined contents were not captured in this input')
        self.collectors = collectors
        self.url_usage = url_usage
        self.mgmt_link = (mgmt_link or '').lower() or None
        self.own = self._own_rules()
        self.admin_logins = self._admin_logins(auth_events)
        # profiles judged = the ones enabled allow rules use (directly or through a group); a config with no allow rules (a template such as
        # Palo Alto's Iron-Skillet) is judged on every defined profile. Unused "Alert-Only" profiles (Iron-Skillet ships them for staged
        # roll-outs, many customer configs keep them) are not findings - found 17 Oct 2026 testing the vendor's own day-one template.
        self.template = not self.allow
        self.used = {}
        kinds = set(self.profiles) | {'virus', 'spyware', 'vulnerability', 'url-filtering', 'file-blocking', 'wildfire-analysis'}
        for e in self.allow:
            ps = e.find('profile-setting')
            if ps is None:
                continue
            for kind in kinds:
                self.used.setdefault(kind, set()).update(m(ps, f'profiles/{kind}'))
                for g in m(ps, 'group'):
                    self.used[kind].update(m(self.groups.get(g), kind))
        # Legacy reference inventory; absence from configuration does not identify a predefined profile.
        self.predefined = {k: sorted(v - set(self.profiles.get(k, {}))) for k, v in self.used.items() if v - set(self.profiles.get(k, {}))}
        self.results = []

    # --- helpers -------------------------------------------------------------------------------------------------
    def _own_rules(self):
        """Names of enabled allow rules that carry only the firewall's OWN traffic: every source is one of the firewall's own addresses
        (service-route source, data interface, 127.168.0.0/16) and every App-ID is a Palo Alto cloud / infrastructure App-ID. Security
        profiles are not expected on them (18 Oct 2026: a firewall's own WildFire / PAN-DB service rule was an 'allow rule without
        profiles'). A rule that also allows anything else (ssh, any, a user network) stays counted."""
        import ipaddress
        from . import checks, registry   # late import: checks imports this module
        reg = registry.data()
        apps_ok = OWN_INFRA_APPS | {a['app_id'] for a in reg.get('firewall_own_traffic_app_ids', []) if a.get('app_id')} \
            | {a for x in reg.get('services', []) for a in x.get('app_ids', [])}
        ips = set(checks.service_route_ips(self.root))
        for i in self.root.iterfind('.//network/interface//entry'):
            l3 = i.find('layer3') if i.find('layer3') is not None else i
            ips |= {(a.get('name') or '').split('/')[0] for a in l3.iterfind('ip/entry')}
        ips.discard('')
        names = {e.get('name'):e.findtext('ip-netmask') for e in self.root.iterfind('.//address/entry') if e.findtext('ip-netmask')}
        own = set()
        for name, apps in checks._own_rules(self.root, sorted(ips), self.internet or None):
            e = next((r for r in self.allow if r.get('name') == name), None)
            srcs = m(e, 'source') if e is not None else []
            def exact_source(name):
                if name == checks.OWN_INTERNAL:
                    return True  # documented PAN-generated source range, not an ordinary customer subnet
                value = names.get(name, name)
                try:
                    network = ipaddress.ip_network(value, strict=False)
                    return network.prefixlen == network.max_prefixlen and any(network.network_address == ipaddress.ip_address(ip) for ip in ips)
                except ValueError:
                    return False
            if srcs and all(exact_source(x) for x in srcs) \
                    and apps and all(a in apps_ok or a.startswith('paloalto-') for a in apps) and e.findtext('negate-source') != 'yes':
                own.add(name)
        return own

    def _admin_logins(self, auth):
        """Administrator logins from the system log -> ([(time, user, ip, how)], since) or None when the input holds none (1.7.2:
        permitted entries nobody logged in from were removed by hand). 'User x logged in via Web|CLI from ip' and 'authenticated for user
        'x'. From: ip' without an authentication profile, or with an administrators' profile; GlobalProtect / captive-portal logins (their own
        profile) and console logins are not administrator access from the network."""
        evs = (auth or {}).get('events') or []
        if not evs:
            return None   # no login events at all = the input does not hold them, never "nobody logged in"
        admin_prof = {(x.text or '').strip() for x in self.root.iterfind('.//deviceconfig/system/authentication-profile')} | \
            {(x.text or '').strip() for x in self.root.iterfind('mgt-config/users/entry/authentication-profile')}
        out = []
        for e in evs:
            d = e.get('description', '')
            v = re.search(r'^User (\S+) logged in via (.+?) from ([0-9a-fA-F:.]+)', d)
            a = re.search(r"authenticated for user '([^']*)'\.(?:\s*auth profile '([^']*)')?[^\n]*?From: ([0-9a-fA-F:.]+)", d)
            if v:
                out.append((e.get('time', ''), v.group(1), v.group(3).rstrip('.'), v.group(2)))
            elif a and (e.get('eventid') in ('auth-success', '') ) and (not a.group(2) or a.group(2) in admin_prof):
                out.append((e.get('time', ''), a.group(1), a.group(3).rstrip('.'), 'authentication'))
        return out, (auth or {}).get('since', '')

    def own_note(self, rules=None):
        """Evidence note naming the own-traffic rules left out of a rule count."""
        left = set(self.own) if rules is None else {e.get('name') for e in rules}   # two steps: Cython 3 crashes on the one-line form
        left = sorted(left & self.own)
        return f" · not counted: {', '.join(left)} (the firewall's own connections to Palo Alto services)" if left else ''

    def in_use(self, kind):
        """{name: profile} of one kind that the checks judge (see __init__) - defined in the configuration."""
        allp = self.profiles.get(kind, {})
        return {n: e for n, e in allp.items() if n in self.used.get(kind, set())}

    def assessed_profiles(self, kind):
        """Resolve attached settings from config or the supplied predefined slice, never from name alone."""
        resolved, unknown, basis = {}, {}, {}
        for name in sorted(self.used.get(kind, set())):
            profile = self.profiles.get(kind, {}).get(name)
            origin = 'configuration'
            if profile is None:
                profile = self.captured_profiles.get(kind, {}).get(name)
                origin = 'captured predefined profiles'
            if profile is None:
                unknown[name] = 'referenced profile contents unavailable'
            else:
                resolved[name], basis[name] = profile, origin
        return resolved, unknown, basis

    def scope_note(self, kind=None):
        """Scope remarks for a profile check: template config, Palo Alto predefined profiles in use, own-traffic rules not counted."""
        return self._scope_note(kind) + (self.own_missing(kind) if kind else '')

    def own_missing(self, kind):
        """own_note for the own-traffic rules that lack this profile type (the ones a count would otherwise include)."""
        return self.own_note([e for e in self.allow if e.get('name') in self.own and not self.rule_profiles(e, kind)])

    def _scope_note(self, kind=None):
        pre = self.predefined.get(kind, []) if kind else []
        return ((' · no enabled allow rules; profile attachment assessment is out of scope')
                if self.template else '') + (f" · referenced profile(s) outside the configuration: {', '.join(pre)}; contents require separate evidence" if pre else '')

    def advise(self, steps=(), cli=(), verify=(), n=12):
        """Fix advice with the real names for the check just added (only when it failed or is partly met); advice.json adds the general
        explanation. CLI lines are examples for the operator - the engine never changes a firewall."""
        r = self.results[-1]
        if r['status'] in ('fail', 'partial', 'review') or r['check_id']=='MGT-ADMIN-AUTH' and r['status']=='info':
            adv = {k: list(v)[:n] for k, v in (('steps', steps), ('cli', cli), ('verify', verify)) if v}
            if adv:
                r['advice'] = adv
    def lic(self, *ids):
        """True / False whether the supplied parsed set contains a usable grant (tiers resolved); None when the input holds no licence list."""
        if self.licensed is None:
            return None
        if set(ids) & self.licensed:
            return True
        return None if set(ids) & (getattr(self.licensed, 'entitled', set()) | getattr(self.licensed, 'uncertain', set())) else False   # False: no matching usable grant in this supplied set

    def part_offer(self, ids, part):
        """The licence block for the part of a test this firewall is subscription record not found in supplied inventory for (shown with the test; the verdict leaves the part out)."""
        from . import registry
        return {**registry.licence_offer(list(ids)), 'part': part}

    def add(self, cid, area, title, severity, status, evidence, recommendation, advice=None, licence=None):
        attachment = cid in {'POL-PROFILES','PRF-ANTIVIRUS','PRF-VULNERABILITY','PRF-DNS-SINKHOLE','PRF-WILDFIRE','PRF-FILE-BLOCKING'}
        if attachment and not self.allow:
            status, evidence, recommendation, advice = 'info', 'No enabled allow rules in this assessment scope; attachment coverage is not applicable.', '', None
        direction = cid in {'MGT-EXPOSED','POL-INBOUND-ANY','NET-NAT-ANY','POL-PUBLISHED','POL-BROAD-OVERRIDE','POL-SMTP-SOURCE','POL-UNKNOWN-APPS','PRF-DNS-DOH','NET-NAT-HYGIENE'}
        if direction and not self.internet:
            status='untested'
            evidence='Internet-facing zone roles were not supplied. This direction-dependent check was not assessed; review the captured zone, interface and NAT references.'
            recommendation='Provide the intended Internet-facing zone roles and verify complete policy matching before selecting a change.'
            advice=None
        evidence = re.sub(r'^[\s;.,]+', '', evidence) or '-'   # parts that start with '; ' when the first part is empty
        full = evidence
        if len(evidence) > EVIDENCE_MAX:   # never lose names silently: cut at a list boundary, say so, keep the full text (1.7.1)
            k = max(evidence.rfind('; ', 0, EVIDENCE_MAX - 80), evidence.rfind(', ', 0, EVIDENCE_MAX - 80))
            evidence = evidence[:k if k > EVIDENCE_MAX // 2 else EVIDENCE_MAX - 80] + ' ... (shortened - open complete evidence for the full list)'
        self.results.append(dict(check_id=cid, area=area, title=title, severity=severity, status=status,
                                 evidence=evidence, recommendation=recommendation, **({'advice': advice} if advice else {}),
                                 **({'licence': licence} if licence else {}),
                                 recorded_observation=full, observed=self.observation(cid),
                                 **({'direction_references':dict(declared_zones=sorted(self.internet),candidate_zones=sorted(self.internet_candidates),basis='candidate names/routing do not establish Internet roles')} if direction else {}),
                                 **({'evidence_full': full} if full != evidence else {})))

    def management_references(self):
        """Assigned interface profile references, including definitions absent from this input."""
        profiles = {p.get('name'): p for p in self.dev.findall('network/profiles/interface-management-profile/entry')}
        zone_of = {i: z for z, ze in self.zones.items() for i in m(ze, 'network/layer3')}
        rows = []
        for e in self.dev.iterfind('network/interface//entry'):
            node = e.find('layer3/interface-management-profile')
            if node is None:
                node = e.find('interface-management-profile')
            if node is not None:
                raw = node.text or ''
                name = raw.strip()
                rows.append(dict(interface=e.get('name'), zone=zone_of.get(e.get('name'), '?'),
                                 profile=name, raw_reference=raw,
                                 resolution='resolved' if name in profiles else 'definition absent from this input'))
        return rows

    def profile_observation(self, kind, observations=None):
        resolved, unknown, basis = self.assessed_profiles(kind)
        items, paths = [], []
        for rule in self.allow:
            refs = self.rule_profiles(rule, kind)
            if refs:
                items.append(dict(object='Rule '+str(rule.get('name')), settings=dict(profile_type=kind, profiles=refs)))
                paths.append('devices/entry/vsys/entry/rulebase/security/rules/entry[@name='+repr(rule.get('name'))+']/profile-setting')
        if self.template:items.append(dict(object='Template scope',settings=dict(profile_type=kind, references=sorted(self.used.get(kind,set())))))
        for name, profile in resolved.items():
            base=('captured predefined/profiles/' if basis[name]!='configuration' else 'shared/profiles/' if name not in {e.get('name') for e in self.vs.findall('profiles/'+kind+'/entry')} else 'devices/entry/vsys/entry/profiles/')+kind+'/entry[@name='+repr(name)+']'
            paths.append(base)
            if kind == 'virus':
                entries=profile.findall('decoder/entry')
                for e in entries:items.append(dict(object=name+' / decoder '+str(e.get('name')),settings={k:e.findtext(k) for k in ('action','wildfire-action','mlav-action')}))
            elif kind == 'wildfire-analysis':
                entries=profile.findall('rules/entry')
                for e in entries:items.append(dict(object=name+' / analysis rule '+str(e.get('name')),settings=dict(applications=m(e,'application'),file_types=m(e,'file-type'),direction=e.findtext('direction'),analysis=e.findtext('analysis'))))
            elif kind == 'spyware':
                entries=[x for x in observations or [] if x['profile']==name]
                for row in entries:items.append(dict(object=name+' / '+dns_ui(row['category']),settings={k:v for k,v in row.items() if k not in ('profile','category','rules')}))
            else:entries=[]
            if not entries:items.append(dict(object=name,settings=dict(contents='No assessed action rows captured',basis=basis[name])))
        for name, reason in unknown.items():items.append(dict(object=name,settings=dict(resolution=reason)))
        keys=['config']+(['predefined_security_profiles'] if any(v!='configuration' for v in basis.values()) else [])
        if kind=='spyware':keys.append('licences')
        return dict(items=items,locators=sorted(set(paths)),source_keys=keys,details_recorded=bool(items),
                    limits=['Assessed attachments and captured settings only; effective inspection and transaction outcomes remain unverified.'])

    def auth_observation(self, cid):
        """Only authentication references and control settings; never credential XML."""
        profs, seqs = self._auth_targets()
        items, locators = [], []
        def record(path, name, values):
            locators.append(path);items.append(dict(object=name, settings=values))
        def profile(ref, target):
            if ref in seqs:
                record(target, ref+' / sequence', dict(profiles=seqs[ref], resolution='resolved sequence' if seqs[ref] else 'empty sequence'))
            names=seqs[ref] if ref in seqs else [ref]
            for name in names or ['']:
                e, shared=profs.get(name,(None,''))
                path=('shared/' if shared else 'devices/entry/vsys/entry/')+'authentication-profile/entry[@name='+repr(name)+']'
                values=dict(profile=name or None, resolution='resolved' if e is not None else 'contents unavailable',
                    method=self._method(e)[0] if e is not None else None,
                    failed_attempts=e.findtext('lockout/failed-attempts') if e is not None else None,
                    lockout_minutes=e.findtext('lockout/lockout-time') if e is not None else None,
                    additional_factors=e.findtext('multi-factor-auth/mfa-enable') if e is not None else None,
                    enforcement='unverified')
                record(path, (name or '<absent>')+' / '+target, values)
        if cid.startswith('GP-'):
            for kind in ('portal','gateway'):
                for g in self.root.iter('global-protect-'+kind):
                    for ent in g.findall('entry'):
                        cert=ent.findtext('portal-config/certificate-profile' if kind=='portal' else 'certificate-profile')
                        for ca in ent.iter('client-auth'):
                            for c in ca.findall('entry'):
                                path='devices/entry/vsys/entry/global-protect/global-protect-'+kind+'/entry[@name='+repr(ent.get('name'))+']/client-auth/entry[@name='+repr(c.get('name'))+']'
                                name=kind+' '+str(ent.get('name'))+' / '+str(c.get('name'))
                                ref=c.findtext('authentication-profile')
                                # Exact captured parent path is recorded below by walking the tree.
                                record(path,name,dict(authentication_reference=ref,certificate_profile=cert,
                                    credential_or_certificate_required=c.findtext('user-credential-or-client-cert-required'),
                                    certificate_requirement='password and certificate' if c.findtext('user-credential-or-client-cert-required')=='no' and cert else 'not established',
                                    enforcement='unverified'))
                                profile(ref or '',name)
        else:
            global_ref=self.dev.findtext('deviceconfig/system/authentication-profile')
            record('devices/entry/deviceconfig/system/authentication-profile','global administrator authentication',dict(profile=global_ref))
            if global_ref:profile(global_ref,'global administrator authentication')
            for e in self.root.findall('mgt-config/users/entry'):
                ref=e.findtext('authentication-profile')
                record('mgt-config/users/entry[@name='+repr(e.get('name'))+']','Administrator '+str(e.get('name')),dict(authentication_profile=ref,certificate_profile=e.findtext('certificate-profile'),method='profile reference' if ref else 'local or external path requires review',enforcement='unverified'))
                if ref:profile(ref,'Administrator '+str(e.get('name')))
            e=self.dev.find('deviceconfig/setting/management/admin-lockout')
            record('devices/entry/deviceconfig/setting/management/admin-lockout','global administrator lockout',dict(failed_attempts=e.findtext('failed-attempts') if e is not None else None,lockout_minutes=e.findtext('lockout-time') if e is not None else None))
        # Use exact positional XML locators for captured references, including shared objects.
        exact=[]
        def walk(e,path):
            if e.tag in ('client-auth','authentication-profile','authentication-sequence','admin-lockout'):
                exact.append(path)
            counts={}
            for child in e:
                counts[child.tag]=counts.get(child.tag,0)+1
                walk(child,path+'/'+child.tag+'['+str(counts[child.tag])+']')
        walk(self.root,'config')
        return dict(items=items,locators=sorted(set(exact)),source_keys=['config'],details_recorded=bool(items),
                    limits=['Captured authentication references and explicit settings only; absent values are not defaults. Provider policy, alternate login paths and actual factor/lockout enforcement remain unverified.'])

    def observation(self, cid):
        """Whitelisted captured settings only: never copy credential-bearing XML."""
        if cid in ('GP-MFA','GP-LOCKOUT','MGT-ADMIN-AUTH','MGT-ADMIN-LOCKOUT'):
            return self.auth_observation(cid)
        items, paths, limits = [], [], []
        sys = self.dev.find('deviceconfig/system')
        def add(path, obj, values):
            paths.append(path);items.append(dict(object=obj, settings=values))
        if cid in ('PRF-ANTIVIRUS','PRF-WILDFIRE'):
            return self.profile_observation('virus' if cid=='PRF-ANTIVIRUS' else 'wildfire-analysis')
        if cid.startswith('PRF-URL-'):
            used={p for e in self.allow if self.outbound(e) for p in self.rule_profiles(e,'url-filtering')}
            if self.template:used=self.used.get('url-filtering',set())
            for name in sorted(used):
                profile=self.profiles.get('url-filtering',{}).get(name)
                values={a:m(profile,a) for a in URL_ACTIONS} if profile is not None else self.predef_url.get(name)
                rules=[e.get('name') for e in self.allow if self.outbound(e) and name in self.rule_profiles(e,'url-filtering')]
                if values is None:add('profiles/url-filtering/entry[@name='+repr(name)+']',name,dict(rules=rules,resolution='contents unavailable'))
                else:
                    add('profiles/url-filtering/entry[@name='+repr(name)+']',name,dict(rules=rules,basis='configuration' if profile is not None else self.predef_basis))
                    for action,categories in values.items():
                        if categories:add('profiles/url-filtering/entry[@name='+repr(name)+']/'+action,name+' / '+action,dict(categories=categories))
            return dict(items=items,locators=sorted(set(paths)),source_keys=['config','predefined_url'],details_recorded=bool(items),limits=['Captured category actions only; complete effective defaults and actual URL enforcement remain unverified.'])
        if cid in ('POL-PROFILES','POL-CLEANUP','POL-BROAD-OVERRIDE','POL-SMTP-SOURCE','POL-HOST-BITS'):
            entries=self.enabled[-1:] if cid=='POL-CLEANUP' else self.vs.findall('rulebase/application-override/rules/entry') if cid=='POL-BROAD-OVERRIDE' else self.allow
            for e in entries:
                values=dict(action=e.findtext('action'),from_zones=m(e,'from'),to_zones=m(e,'to'),sources=m(e,'source'),destinations=m(e,'destination'),applications=m(e,'application'),services=m(e,'service'),log_end=e.findtext('log-end'))
                if cid=='POL-PROFILES':values.update(profile_groups=m(e,'profile-setting/group'),profiles={k:self.rule_profiles(e,k) for k in ('virus','spyware','vulnerability','url-filtering','wildfire-analysis','file-blocking')})
                add('devices/entry/vsys/entry/rulebase/'+('application-override' if cid=='POL-BROAD-OVERRIDE' else 'security')+'/rules/entry[@name='+repr(e.get('name'))+']',e.get('name'),values)
            if not entries:add('devices/entry/vsys/entry/rulebase','assessed rule inventory',dict(rules=0))
            limits.append('Captured match fields and references only; effective policy and traffic enforcement remain unverified.')
        elif cid == 'NET-VPN-CRYPTO':
            net=self.dev.find('network')
            for g in self.dev.findall('network/ike/gateway/entry'):
                if g.findtext('disabled')=='yes':continue
                version=g.findtext('protocol/version') or 'ikev1'
                for protocol in (['ikev2'] if version=='ikev2' else ['ikev1'] if version=='ikev1' else ['ikev2','ikev1']):
                    ref=(g.findtext('protocol/'+protocol+'/ike-crypto-profile') or 'default').strip()
                    e=next((p for p in net.findall('ike/crypto-profiles/ike-crypto-profiles/entry') if p.get('name')==ref),None)
                    add('devices/entry/network/ike/gateway/entry[@name='+repr(g.get('name'))+']/protocol/'+protocol,g.get('name')+' / '+protocol,dict(profile=ref,resolution='resolved' if e is not None else 'contents unavailable',encryption=m(e,'encryption'),authentication=m(e,'hash'),dh=m(e,'dh-group')))
                    paths.append('devices/entry/network/ike/crypto-profiles/ike-crypto-profiles/entry[@name='+repr(ref)+']')
            for t in self.dev.findall('network/tunnel/ipsec/entry'):
                if t.findtext('disabled')=='yes' or t.find('auto-key') is None:continue
                ref=(t.findtext('auto-key/ipsec-crypto-profile') or 'default').strip()
                e=next((p for p in net.findall('ike/crypto-profiles/ipsec-crypto-profiles/entry') if p.get('name')==ref),None)
                add('devices/entry/network/tunnel/ipsec/entry[@name='+repr(t.get('name'))+']',t.get('name'),dict(profile=ref,resolution='resolved' if e is not None else 'contents unavailable',encryption=m(e,'esp/encryption'),authentication=m(e,'esp/authentication'),dh=m(e,'dh-group') or [e.findtext('dh-group')] if e is not None else []))
                paths.append('devices/entry/network/ike/crypto-profiles/ipsec-crypto-profiles/entry[@name='+repr(ref)+']')
            limits.append('Captured permitted algorithms only; negotiated state and peer operation remain unverified.')
        elif cid == 'MGT-PERMITTED-IP':
            add('devices/entry/deviceconfig/system/permitted-ip', 'management interface',
                dict(permitted_ips=[e.get('name') for e in self.dev.findall('deviceconfig/system/permitted-ip/entry')]))
        elif cid in ('MGT-IFACE-PROFILES', 'MGT-EXPOSED', 'MGT-PERMITTED-BREADTH'):
            entries=self.dev.findall('network/profiles/interface-management-profile/entry')
            add('devices/entry/network/profiles/interface-management-profile', 'profile inventory',dict(definitions=len(entries), assignments=self.management_references()))
            for e in entries:
                add('devices/entry/network/profiles/interface-management-profile/entry',e.get('name'),
                    dict(services={k:e.findtext(k) for k in ('http','telnet','https','ssh','snmp','ping')},
                         permitted_ips=[v.get('name') for v in e.findall('permitted-ip/entry')]))
            limits.append('Configured services and references only; actual reachability and provider authentication are unverified.')
        elif cid == 'MGT-PASSWORD-POLICY':
            e=self.root.find('mgt-config/password-complexity')
            add('mgt-config/password-complexity','local administrator password policy',
                {k:e.findtext(k) if e is not None else None for k in ('enabled','minimum-length','minimum-uppercase-letters','minimum-lowercase-letters','minimum-numeric-letters','minimum-special-characters')})
        elif cid == 'MGT-DYNAMIC-UPDATES':
            for kind in ('threats','anti-virus','wildfire'):
                e=self.dev.find('deviceconfig/system/update-schedule/'+kind+'/recurring')
                add('devices/entry/deviceconfig/system/update-schedule/'+kind,kind,
                    dict(frequencies=[v.tag for v in _kids(e) if v.tag!='threshold'],action=e.findtext('.//action') if e is not None else None))
            limits.append('Schedules do not establish successful download, activation or current signatures.')
        elif cid == 'MGT-NTP':
            e=self.dev.find('deviceconfig/system/ntp-servers')
            for server in _kids(e):
                add('devices/entry/deviceconfig/system/ntp-servers/'+server.tag,server.tag,
                    dict(address=server.findtext('ntp-server-address'),authentication_types=[x.tag for x in _kids(server.find('authentication-type'))]))
            if e is None or not len(e):add('devices/entry/deviceconfig/system/ntp-servers','NTP inventory',dict(servers=0))
            limits.append('Server configuration does not establish time synchronization.')
        elif cid == 'MGT-SNMP':
            e=sys.find('snmp-setting/access-setting/version') if sys is not None else None
            add('devices/entry/deviceconfig/system/snmp-setting/access-setting/version','SNMP access configuration',dict(version_node_present=e is not None,versions=[v.tag for v in _kids(e)]))
        elif cid == 'MGT-ADMIN-LOCKOUT':
            e=self.root.find('.//deviceconfig/setting/management/admin-lockout')
            add('devices/entry/deviceconfig/setting/management/admin-lockout','administrator authentication settings',
                dict(failed_attempts=e.findtext('failed-attempts') if e is not None else None,lockout_minutes=e.findtext('lockout-time') if e is not None else None))
            name=self.root.findtext('.//deviceconfig/system/authentication-profile')
            if name:
                profiles,_=self._auth_targets();p=profiles.get(name,(None,''))[0]
                add('authentication-profile/entry/lockout',name,dict(failed_attempts=p.findtext('lockout/failed-attempts') if p is not None else None,lockout_minutes=p.findtext('lockout/lockout-time') if p is not None else None))
        elif cid in ('POL-INBOUND-ANY','POL-APP-ID','POL-APP-DEFAULT','POL-LOGGING','POL-SHADOWED'):
            assessed=list(self.allow)
            if cid == 'POL-INBOUND-ANY':assessed=[e for e in assessed if self.inbound(e)]
            if cid in ('POL-SHADOWED','POL-LOGGING'):assessed=self.enabled
            add('devices/entry/vsys/entry/rulebase/security/rules','assessed rule inventory',dict(rules=len(assessed),scope='enabled rules' if cid in ('POL-SHADOWED','POL-LOGGING') else 'inbound allow rules' if cid=='POL-INBOUND-ANY' else 'enabled allow rules'))
            for e in assessed:
                add('devices/entry/vsys/entry/rulebase/security/rules/entry',e.get('name'),
                    dict(action=e.findtext('action'),from_zones=m(e,'from'),to_zones=m(e,'to'),sources=m(e,'source'),destinations=m(e,'destination'),
                         applications=m(e,'application'),services=m(e,'service'),log_end=e.findtext('log-end'),log_profile=e.findtext('log-setting')))
            if cid=='POL-LOGGING':
                add('shared/log-settings','configured log destinations',log_destinations(self.root))
                limits.append('Configured forwarding does not establish transmission or collector receipt.')
            if cid=='POL-SHADOWED':limits.append('Limited name/any scan; complete effective rule matching is not resolved.')
        elif cid == 'LOG-SYSTEM-CONFIG':
            add('shared/log-settings','device log match lists',dict(destinations=log_destinations(self.root)['shared']))
            limits.append('Configuration only; actual transmission and collector receipt are unverified.')
        elif cid == 'LOG-USER-ID':
            for name,e in self.zones.items():add('devices/entry/vsys/entry/zone/entry/enable-user-identification',name,dict(enable_user_identification=e.findtext('enable-user-identification')))
            limits.append('Zone enablement does not establish mappings or user fields in logs.')
        return dict(items=items,locators=sorted(set(paths)),limits=limits,
                    source_keys=['config'] if items else [],details_recorded=bool(items))

    def rule_profiles(self, e, kind):
        """Profile names of one kind a rule uses, set directly or through its profile group ('default' group if none)."""
        ps = e.find('profile-setting')
        if ps is None:
            return []
        out = m(ps, f'profiles/{kind}')
        for g in m(ps, 'group'):
            out += m(self.groups.get(g), kind)
        return sorted(set(out))

    def outbound(self, e):
        return bool(set(m(e, 'to')) & self.internet) and not (set(m(e, 'from')) & self.internet)

    def inbound(self, e):
        return bool(set(m(e, 'from')) & self.internet) and not (set(m(e, 'to')) & self.internet)

    def any_source(self, e):
        """True when a rule's source is in effect anyone: 'any', a negated source, or an address object / group holding 0.0.0.0/0 or ::/0.
        Host and network objects, FQDN objects, ranges, regions and external lists are LISTED sources (18 Oct 2026: a rule from three
        partner host objects named after their FQDNs was filed under 'from the internet with ANY')."""
        return e.findtext('negate-source') == 'yes' or any(self._is_any_addr(s, set()) for s in m(e, 'source'))

    def _is_any_addr(self, name, seen):
        if name in ('any', '0.0.0.0/0', '::/0'):
            return True
        if name in seen:
            return False
        seen.add(name)
        a = self.addresses.get(name)
        if a is not None:
            net, rng, wild = ((a.findtext(t) or '').strip() for t in ('ip-netmask', 'ip-range', 'ip-wildcard'))
            try:
                return bool(net) and ipaddress.ip_network(net, strict=False).prefixlen == 0 or rng in ('0.0.0.0-255.255.255.255', '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff') \
                    or wild.endswith('/255.255.255.255')
            except ValueError:
                return False
        g = self.addr_groups.get(name)
        return g is not None and any(self._is_any_addr(x, seen) for x in m(g, 'static'))

    def attach_advice(self, miss, what):
        """Preserve attachments; selecting a compatible profile is a per-flow decision."""
        self.advise([f"Review {self.names(miss, 15)} for {what}. Resolve the required profile contents and scope; preserve existing profile types and approved exceptions before changing attachments."] if miss else [], [], n=15)

    @staticmethod
    def names(es, n=8):
        es = list(es)
        return ', '.join(e.get('name') if hasattr(e, 'get') else str(e) for e in es[:n]) + (f' (+{len(es) - n} more)' if len(es) > n else '')

    # --- checks --------------------------------------------------------------------------------------------------
    def management(self):
        A = 'Management and device'
        ver = self.root.get('detail-version') or self.root.get('version') or '?'
        self.add('MGT-VERSION', A, 'PAN-OS version inventory (CVE matching not performed)', 'high', 'info',
                 f'PAN-OS {ver} (from the config); advisory applicability has not been checked.', 'Review current vendor advisories for this exact release and configuration.')
        ips = [e.get('name') for e in self.dev.findall('deviceconfig/system/permitted-ip/entry')]
        gw = (self.dev.findtext('deviceconfig/system/default-gateway') or '').strip()
        # 1.7.2: an MGT port with its link down and no default gateway is reachable only from its own subnet - lower risk
        unused = not ips and self.mgmt_link == 'down' and not gw
        mip = (self.dev.findtext('deviceconfig/system/ip-address') or '').strip()
        addr = {e.get('name'): e.findtext('ip-netmask') for e in self.root.iterfind('.//address/entry')}
        pub = [v for v in ips if _remote(addr.get(v, v) or v)]
        # 1.7.4 (owner): management access depends on each site - list who can reach it and mark it for review, never FAILED
        self.add('MGT-PERMITTED-IP', A, 'Management interface limited to admin networks', 'high', 'pass' if ips and not pub else 'review',
                 (f"permitted IPs: {', '.join(ips)}" + (f" · remote management from public address(es): {', '.join(pub)} - review that each is still "
                                                         'yours and needed (a home or ISP address can later belong to someone else)' if pub else '')) if ips else
                 (f"MGT port unused (link down, no default gateway){' - only a host on the ' + mip + ' subnet could reach it' if mip else ''}; "
                  'permitted IPs are still recommended for the break-glass path') if unused else
                 'permitted IPs: none - every address that can reach the MGT port can try the admin login'
                 + (f" (link {self.mgmt_link}{', default gateway ' + gw if gw else ', no default gateway'})" if self.mgmt_link else ''),
                 'Review who can reach the management interface (Device > Setup > Interfaces > Management > Permitted IP Addresses).')
        risky, open_ = [], []
        assigned = self.management_references()
        used_names = {x['profile'] for x in assigned if x['resolution']=='resolved'}
        for p in self.dev.findall('network/profiles/interface-management-profile/entry'):
            if p.get('name') not in used_names:
                continue
            on = [c.tag for c in p if (c.text or '').strip() == 'yes' and c.tag in ('http', 'telnet', 'https', 'ssh', 'snmp')]
            if 'http' in on or 'telnet' in on:
                risky.append(f"{p.get('name')} ({'/'.join(on)})")
            elif on and not p.findall('permitted-ip/entry'):
                open_.append(f"{p.get('name')} ({'/'.join(on)})")
        unresolved = [x for x in self.management_references() if x['resolution'] != 'resolved']
        caveat = ('; unresolved assigned management profiles: ' + ', '.join(x['interface'] + '=' + (x['profile'] or '[empty]') for x in unresolved)) if unresolved else ''
        st = 'fail' if risky else 'partial' if open_ else 'untested' if unresolved else 'pass' if assigned else 'info'
        self.add('MGT-IFACE-PROFILES', A, 'Assigned management profiles: HTTP/Telnet and permitted-IP settings', 'high', st,
                 ((f"clear-text management: {', '.join(risky)}. " if risky else '') + (f"no permitted-IP list: {', '.join(open_)}" if open_ else '')
                 or ('no captured HTTP/Telnet enablement on resolved assigned profiles; address breadth is assessed separately' if assigned else 'No assigned interface-management profiles in this scope; unused definitions are inventory.')) + caveat, 'Review HTTP/Telnet and permitted-IP settings on the assigned interfaces.')
        self.results[-1]['assignment_assessment'] = dict(references=assigned, unused_profiles=sorted(p.get('name') for p in self.dev.findall('network/profiles/interface-management-profile/entry') if p.get('name') not in used_names), active_reachability='not assessed')
        self.exposure()
        pc = self.root.find('mgt-config/password-complexity')
        every = self.root.findall('mgt-config/users/entry')
        admins = every
        en = setting(pc,'enabled')
        length = setting(pc,'minimum-length',1,128)
        local_password = [a for a in admins if not a.findtext('authentication-profile') and a.findtext('client-certificate-only') != 'yes']
        minimum = self.site_policy.get('admin_minimum_password_length',12)
        baseline = self.site_policy.get('admin_password_baseline','FirewallVitals local-password baseline')
        status = 'info' if every and not local_password else 'untested' if not every or en['state']!='explicit' or en['value'] not in ('yes','no') else 'fail' if en['value']=='no' else 'untested' if length['parsed'] is None else 'partial' if length['parsed'] < minimum else 'pass'
        self.add('MGT-PASSWORD-POLICY', A, 'Local password complexity: enablement and minimum-length baseline', 'medium', status,
                 f"complexity enablement: {en['value'] if en['state']=='explicit' else en['state']}; minimum length: {length['value'] if length['value'] else length['state']}; {len(local_password)} local-password account paths; baseline {baseline}: minimum {minimum}",
                 'Review applicable local-password controls against the named baseline; external provider policy and password enforcement require their own evidence.')
        self.results[-1]['password_assessment']=dict(enablement=en,minimum_length=length,baseline=baseline,required_minimum=minimum,local_password_paths=len(local_password),account_inventory_present=bool(every),enforcement='not assessed')
        local = [a.get('name') for a in admins if not a.findtext('authentication-profile')]
        weak = [a.get('name') for a in admins if (a.findtext('phash') or '').startswith('$1$') or (a.findtext('phash') or '') in ('[removed:md5]', '[removed:$1$]')]
        self.add('MGT-ADMIN-AUTH', A, 'Administrator authentication inventory and recorded password-hash type', 'high',
                 'fail' if weak else 'info' if admins else 'untested',
                 f"{len(admins)} admin accounts, {len(local)} local only ({', '.join(local[:8])})" + (f"; old MD5 password hash: {', '.join(weak)}" if weak else '')
                 + '; central authentication and MFA are assessed per assigned path; account counts do not establish either',
                 'Review assigned authentication paths and provider MFA; identify emergency and service-account purposes with the owner. Reset recorded old MD5 hashes.')
        # 1.9.0 (firewall-fix lesson): offer only profiles that really carry MFA - a local-database or plain LDAP profile is no MFA - and keep
        # read-only accounts apart: a tool's API key can break when its account moves to another authentication profile
        mfa, plain = [], []
        for a in self.root.findall('shared/authentication-profile/entry') + self.vs.findall('authentication-profile/entry'):
            meth = [c.tag for c in _kids(a.find('method'))]
            if 'saml-idp' in meth:
                mfa.append((a.get('name'), 'SAML - verify MFA enforcement at the identity provider'))
            elif 'radius' in meth:
                mfa.append((a.get('name'), 'RADIUS - MFA only if the RADIUS server enforces it'))
            else:
                plain.append(f"{a.get('name')} ({', '.join(meth) or 'no method'})")
        ro = [u.get('name') for u in admins if u.get('name') in local and u.find('permissions/role-based/superreader') is not None]
        move = sorted(u for u in local if u not in ro)
        brk = None  # Emergency-account intent is owner context, never XML order.
        self.advise(([f"Verify provider MFA enforcement before assigning a supported authentication profile ({'; '.join(f'{n}: {how}' for n, how in mfa)}) to: {', '.join(move) or '-'}"
                      + (f"; keep '{brk}' as the break-glass account." if brk else '.')] if mfa else
                     [f"Verify and configure provider-enforced MFA using a supported SAML or RADIUS integration; additional Factors on a profile are not enforced for administrator logins. "
                      f"Other captured profiles: {', '.join(plain) or 'none'}; after validating the login path, assign it to {', '.join(move) or 'the admins'}"
                      + (f" and keep '{brk}' as the break-glass account." if brk else '.')] if local else [])
                    + ([f"Read-only account(s) {', '.join(ro)}: give them MFA too when people log in with them; leave an account local only when a "
                        "tool uses its API key - a new authentication profile can break the key."] if ro else [])
                    + ([f"Reset the password of {', '.join(weak)} (old MD5 hash)."] if weak else []),
                    [])
        us = self.dev.find('deviceconfig/system/update-schedule')
        got = {}
        for kind in ('threats', 'anti-virus', 'wildfire'):
            k = us.find(kind) if us is not None else None
            rec = k.find('recurring') if k is not None else None
            freq = [c.tag for c in rec if c.tag != 'threshold'] if rec is not None else []
            act = rec.findtext('.//action') if rec is not None else None
            got[kind] = (freq[0] if freq else None, act)
        # 1.8.0: judge only the content the firewall is licensed for (threats / antivirus: Threat Prevention; WildFire: a WildFire licence)
        need = {'threats': 'threat_prevention', 'anti-virus': 'threat_prevention', 'wildfire': 'wildfire'}
        unlic = [k for k in got if self.lic(need[k]) is False]
        ok = {'threats': lambda v: v[0] and v[1] == 'download-and-install', 'anti-virus': lambda v: v[0] and v[1] == 'download-and-install',
              'wildfire': lambda v: v[0] == 'real-time' or v[0] == 'every-min' and v[1] == 'download-and-install'}
        judged = [k for k in got if k not in unlic]
        good = bool(judged) and all(ok[k](got[k]) for k in judged)
        self.add('MGT-DYNAMIC-UPDATES', A, 'Threat, antivirus and WildFire update schedules', 'high',
                 'info' if not judged else 'pass' if good else 'partial' if any(got[k][0] for k in judged) else 'fail',
                 '; '.join(f"{k}: {'subscription record not found in supplied inventory - not judged' if k in unlic else (v[0] or 'not scheduled') + (' / ' + v[1] if v[1] else '')}" for k, v in got.items()),
                 'Review recurrence, install action and release delay against the approved operating policy. Real-time and every-minute WildFire use different configuration branches.',
                 licence=self.part_offer(sorted({need[k] for k in unlic}), f"content updates for {', '.join(unlic)}") if unlic else None)
        ntp = [x for x in ntp_configuration(self.root) if x['address']['state']=='explicit']
        self.add('MGT-NTP', A, 'NTP server address configuration', 'low', 'pass' if ntp else 'fail',
                 f'{len(ntp)} configured NTP server addresses; synchronization is a separate observation.', 'Configure NTP servers appropriate to the site time design.')
        sysc = self.dev.find('deviceconfig/system')
        snmpv = [c.tag for c in _kids(sysc.find('snmp-setting/access-setting/version'))] if sysc is not None and sysc.find('snmp-setting/access-setting/version') is not None else []
        self.add('MGT-SNMP', A, 'SNMP version configuration (no captured SNMPv2c)', 'medium', 'partial' if 'v2c' in snmpv else 'pass',
                 f"SNMP {', '.join(snmpv)}" + (' - the community string travels in clear text' if 'v2c' in snmpv else '') if snmpv else 'SNMP not configured',
                 'Use SNMPv3 (authentication + privacy); if v2c must stay, allow SNMP only from the monitoring server.')
        self.advise(['Device > Setup > Operations > SNMP Setup: switch to V3 with a user (SHA + AES); limit SNMP on the interface management profiles to the monitoring server'] if 'v2c' in snmpv else [])
        banner = (sysc.findtext('login-banner') or '').strip() if sysc is not None else ''
        message = (sysc.findtext('motd-and-banner/message') or '').strip() if sysc is not None else ''
        message_enabled = sysc.findtext('motd-and-banner/motd-enable') if sysc is not None else None
        active_message = message_enabled == 'yes' and bool(message)
        banners = dict(pre_login=dict(configured=bool(banner), characters=len(banner)),
                       post_login=dict(enabled=message_enabled == 'yes', enablement=message_enabled,
                                       text_present=bool(message), characters=len(message), configured=active_message),
                       header=dict(characters=len((sysc.findtext('motd-and-banner/banner-header') or '').strip()) if sysc is not None else 0),
                       footer=dict(characters=len((sysc.findtext('motd-and-banner/banner-footer') or '').strip()) if sysc is not None else 0))
        message_state = ('enabled with text' if active_message else 'disabled (text is stored)' if message_enabled == 'no' and message
                         else 'disabled' if message_enabled == 'no' else 'enabled without text' if message_enabled == 'yes'
                         else 'not enabled (text is stored)' if message else 'not configured')
        self.add('MGT-BANNER', A, 'Administrator login banner and messages', 'low',
                 'pass' if banner else 'review' if active_message else 'fail',
                 ('Pre-login banner: ' + ('configured' if banner else 'not configured')
                  + '; post-login Message of the Day: ' + message_state),
                 'Keep the recorded login messages. If the site requires a notice before authentication, configure Device > Setup > Management > General Settings > Login Banner. The Message of the Day is configured separately under Banners and Messages.')
        self.results[-1]['banner_assessment'] = banners
        self.results[-1]['observed'] = dict(items=[dict(object='Administrator login messages', settings=banners)],
            locators=['devices/entry/deviceconfig/system/login-banner', 'devices/entry/deviceconfig/system/motd-and-banner'],
            source_keys=['config'], details_recorded=True,
            limits=['The login banner is displayed before authentication; the Message of the Day is a separate post-login message.'])
        ha = self.dev.findtext('deviceconfig/high-availability/enabled') == 'yes'
        self.add('MGT-HA', A, 'High availability (second firewall) for a critical perimeter', 'medium', 'info',
                 'HA enabled' if ha else 'no HA pair configured - the firewall is a single point of failure', 'Consider an HA pair for the main perimeter.')

    def exposure(self):
        """TSF-MGT-03 / MGT-04 (17 Oct 2026, first real branch firewalls): management can run on ANY interface through an interface
        management profile (owner: "its not bound to a port"), so judge each interface by its zone: admin services on an internet-facing
        interface (or the GlobalProtect portal / gateway interface) are an exposure; permitted-IP lists must be narrow."""
        import ipaddress
        A = 'Management and device'
        addr = {e.get('name'): e.findtext('ip-netmask') for e in self.root.iterfind('.//address/entry')}
        zone_of = {i: z for z, ze in self.zones.items() for i in m(ze, 'network/layer3')}
        gp_if = {x.text for g in self.root.iter('global-protect-portal') for x in g.iter('interface') if x.text} | \
                {x.text for g in self.root.iter('global-protect-gateway') for x in g.iter('interface') if x.text}
        prof = {p.get('name'): p for p in self.dev.findall('network/profiles/interface-management-profile/entry')}
        svc = lambda p: [s for s in ('https', 'ssh', 'http', 'telnet', 'snmp') if (p.findtext(s) or 'no') == 'yes']
        exposed, used = [], {}
        for i in self.dev.iterfind('network/interface//entry'):
            pn = (i.findtext('layer3/interface-management-profile') or i.findtext('interface-management-profile') or '').strip()
            if not pn or pn not in prof or not svc(prof[pn]):
                continue
            used.setdefault(pn, []).append(i.get('name'))
            z = zone_of.get(i.get('name'), '?')
            if z in self.internet or i.get('name') in gp_if:
                exposed.append((i.get('name'), z, pn, svc(prof[pn]), i.get('name') in gp_if))
        unresolved = [x for x in self.management_references() if x['resolution'] != 'resolved']
        external_unknown = [x for x in unresolved if x['zone'] in self.internet or x['interface'] in gp_if or x['zone'] == '?']
        caveat = lambda xs: ('; unresolved assigned profiles: ' + ', '.join(x['interface'] + '=' + (x['profile'] or '[empty]') for x in xs)) if xs else ''
        reach = lambda p: ', '.join(e.get('name') for e in prof[p].findall('permitted-ip/entry')) or 'ANY address'
        self.add('MGT-EXPOSED', A, 'No admin services (HTTPS, SSH, HTTP, Telnet, SNMP) on internet-facing interfaces', 'critical',
                 'review' if exposed else 'untested' if external_unknown else 'pass',
                 ('remote management on internet-facing interfaces - review: '
                  + '; '.join(f"{n} (zone {z}{', GlobalProtect portal / gateway' if g else ''}): {'/'.join(s)} via profile {p}, reachable from {reach(p)}"
                              for n, z, p, s, g in exposed) if exposed else 'no admin service found in resolved profiles on assessed internet-facing interfaces') + caveat(external_unknown),
                 'Review the internet-facing management: keep it only where the site needs it, from the narrowest addresses, with MFA; else manage over the '
                 'site-to-site VPN, GlobalProtect or an internal admin interface.')
        names = sorted({p for _, _, p, _, _ in exposed})
        self.advise([f"Profile '{p}' (on {', '.join(used.get(p, []))}): is management from the internet needed here? If yes, keep it to the narrowest permitted "
                     "addresses with MFA and patch promptly; if no, remove https and ssh (keep ping if monitoring needs it) or use a ping-only profile."
                     for p in names]
                    + ['Before the commit, make sure the replacement path works: an internal interface (or the site-to-site tunnel) with a profile limited '
                       'to the admin hosts - commit from that path so you are not locked out.',
                       'The GlobalProtect portal and gateway keep working without a management profile on their interface.'],
                    [f'delete network profiles interface-management-profile {q(p)} https' for p in names]
                    + [f'delete network profiles interface-management-profile {q(p)} ssh' for p in names],
                    ['show interface <internet-interface>  (management profile services: no https / ssh)',
                     'from outside: https://<public-address>/ must not show the admin login; ssh must not answer'])
        wide = []
        for pn, ifs in used.items():
            ents = [e.get('name') for e in prof[pn].findall('permitted-ip/entry')]
            if not ents:
                wide.append((pn, 'no permitted-IP list (any address)', 'fail'))
                continue
            for v in ents:
                try:
                    n = ipaddress.ip_network(addr.get(v, v) or v, strict=False)
                except ValueError:
                    continue
                if n.prefixlen <= 8:
                    wide.append((pn, f"{v} = /{n.prefixlen} (practically any address)", 'fail'))
                elif n.is_global and n.prefixlen < 24:
                    wide.append((pn, f"public /{n.prefixlen} ({n.num_addresses:,} addresses)", 'partial'))
        st = 'review' if wide else 'pass'   # 1.7.4 (owner): an owner decision per site - REVIEW, never FAILED
        use_txt, unused = '', []
        if self.admin_logins is not None:   # who actually logs in from each permitted entry (system log in the file / live)
            logins, since = self.admin_logins
            lists = [(pn, 'profile', prof[pn].findall('permitted-ip/entry')) for pn in sorted(used)] + \
                [('management interface', 'mgmt', self.dev.findall('deviceconfig/system/permitted-ip/entry'))]
            rows = []
            for pn, kind, ents in lists:
                for e in ents:
                    v = e.get('name')
                    try:
                        net = ipaddress.ip_network(addr.get(v, v) or v, strict=False)
                    except ValueError:
                        continue
                    hit = [x for x in logins if _in_net(x[2], net)]
                    rows.append((pn, kind, v, hit))
            if rows:
                part = lambda h: f"{len(h)} login(s) by {', '.join(sorted({x[1] for x in h})[:4])}, last {max(x[0] for x in h)[:10]}"
                unused = [(pn, kind, v) for pn, kind, v, h in rows if not h]
                use_txt = (f" · administrator logins per permitted entry since {since or 'the start of the log'}: "
                           + '; '.join(f"{pn} {v}: {part(h) if h else 'none'}" for pn, kind, v, h in rows))
                if unused and st == 'pass':
                    st = 'review'
        if st == 'pass' and unresolved: st = 'untested'
        self.add('MGT-PERMITTED-BREADTH', A, 'Permitted-IP lists on management profiles limited to admin hosts', 'high', st,
                 ('; '.join(f"{p}: {w}" for p, w, _ in wide) or 'resolved active management profiles have no observed broad permitted-IP range') + use_txt + caveat(unresolved),
                 'Review each permitted entry: list only the admin / jump hosts your site needs (/32 or a small admin subnet).')
        self.advise([f"Profile '{p}': {w} - review the required administrator and emergency-access sources before changing this range." for p, w, _ in wide]
                    + (["No administrator login was captured from these permitted entries: " + ', '.join(f"{pn} {v}" for pn, _, v in unused)
                        + '. Review log retention, standby and emergency access with the owner; no removal is selected.'] if unused else []),
                    verify=['Confirm required administrator and emergency access paths before any approved change.'])


    def policy(self):
        A = 'Security policy'
        # application ANY from the internet publishes every port and protocol (fail from any source, partial from listed sources); named
        # App-IDs with service ANY count here only from any source - from listed sources that is POL-APP-DEFAULT's finding (18 Oct 2026)
        inbound = [e for e in self.allow if self.inbound(e)]
        app_any = [e for e in inbound if 'any' in m(e, 'application')]
        svc_any = [e for e in inbound if 'any' not in m(e, 'application') and 'any' in m(e, 'service')]
        anysrc = {e.get('name') for e in app_any + svc_any if self.any_source(e)}
        inbound_any = app_any + [e for e in svc_any if e.get('name') in anysrc]
        listed = [e for e in svc_any if e.get('name') not in anysrc]
        why = lambda e: (('application ANY' if 'any' in m(e, 'application') else f"service ANY for {', '.join(m(e, 'application')[:4])}")
                         + (', from any source' if e.get('name') in anysrc else f", from {len(m(e, 'source'))} listed source(s)"))
        self.add('POL-INBOUND-ANY', A, 'No allow rule from the internet with application ANY, or service ANY from any source', 'critical',
                 'fail' if anysrc & {e.get('name') for e in inbound_any} else 'partial' if inbound_any else 'pass',
                 (f"{len(inbound_any)} rule(s): " + '; '.join(f"{e.get('name')} ({why(e)})" for e in inbound_any[:8])
                  + (f" (+{len(inbound_any) - 8} more)" if len(inbound_any) > 8 else '') if inbound_any else 'none')
                 + (f"; not counted here: {self.names(listed)} - named App-IDs from listed sources, service ANY is in POL-APP-DEFAULT" if listed else ''),
                 'Restrict inbound rules to the published applications (App-ID) and ports; limit sources where possible.')
        self.advise([f"Rule {q(e.get('name'))}: " + ('replace application ANY with the published application(s), service application-default'
                                                     if 'any' in m(e, 'application') else f"set service application-default (applications {', '.join(m(e, 'application'))})")
                     + (', and limit the source (now any)' if e.get('name') in anysrc else '') for e in inbound_any],
                    [f'set rulebase security rules {q(e.get("name"))} application [ <published-app> ]' for e in app_any]
                    + [f'set rulebase security rules {q(e.get("name"))} service application-default' for e in inbound_any])
        bare = [e for e in self.allow if e.find('profile-setting') is None or not (m(e.find('profile-setting'), 'group') or len(_kids(e.find('profile-setting').find('profiles'))))]
        noprof = [e for e in bare if e.get('name') not in self.own]
        self.add('POL-PROFILES', A, 'Security-profile attachment present on assessed allow rules', 'critical',
                 'fail' if len(noprof) > max(2, len(self.allow) // 10) else 'partial' if noprof else 'pass',
                 (f"{len(noprof)} of {len(self.allow)} allow rules without profiles: {self.names(noprof)}" if noprof else f'all {len(self.allow)} allow rules have profiles')
                 + self.own_note(bare) + '; attachment presence only; individual profile types, contents and inspection are assessed separately',
                 'Attach the best-practice profile group to every allow rule (name a group "default" so new rules get it automatically).')
        g = 'default' if 'default' in self.groups else next(iter(self.groups), '<profile-group>')
        self.advise([f"Review the applications and approved exceptions on these rules, then attach an appropriate security-profile group: "
                     f"{self.names(noprof, 15)}",
                     'Rules for the firewall\'s own traffic (source = its service-route address) can stay without profiles if your policy allows it.'],
                    [f'set rulebase security rules {q(e.get("name"))} profile-setting group {q(g)}' for e in noprof], n=15)
        anyapp = [e for e in self.allow if 'any' in m(e, 'application')]
        self.add('POL-APP-ID', A, 'Allow rules name applications (App-ID) instead of ANY', 'high',
                 'pass' if not anyapp else 'partial' if len(anyapp) <= len(self.allow) // 3 else 'fail',
                 f"{len(anyapp)} of {len(self.allow)} allow rules use application ANY" + (f": {self.names(anyapp)}" if anyapp else ''),
                 'Replace ANY with the applications actually used (Policy Optimizer shows them).')
        self.advise([f"Open Policies > Policy Optimizer > No App Specified and convert, one at a time: {self.names(anyapp, 15)}",
                     'For each rule: look at the applications seen in the last 30-90 days, clone the rule with those App-IDs above it, watch the hit counts, then remove the ANY rule.'])
        from .app_services import assess
        ports = assess(self.root, self.allow, self.application_catalogue)
        exposed, unresolved = ports['findings'], ports['unresolved']
        details = [f"Rule {q(x['rule'])}: {x['application']}; service {x['service']}; defaults {x['defaults']}; extra permitted ports {x['extra']}" for x in exposed]
        if unresolved:
            details.append('Definitions to review: ' + '; '.join(x['rule'] + ': ' + x['reason'] for x in unresolved))
        state = 'partial' if exposed else 'untested' if unresolved else 'pass' if ports['checked_rules'] else 'info'
        self.add('POL-APP-DEFAULT', A, 'App-ID rules restrict services to application defaults', 'medium', state,
                 '; '.join(details) if details else f"{len(ports['checked_rules'])} App-ID rule(s): application-default selected or configured destination ports within recorded defaults",
                 'Review required nonstandard ports. Use application-default where no exception is needed; otherwise restrict the service and rule to the required traffic.')
        self.results[-1]['service_assessment'] = ports
        self.advise(['Review the named rules and confirm each nonstandard-port requirement before changing services.',
                     'For rules without a required exception, select application-default under Policies > Security > rule > Service/URL Category.',
                     'For required exceptions, restrict the ports, applications, sources and destinations, document the reason, and review traffic after the change.'])
        nolog = [e for e in self.enabled if e.findtext('log-end') == 'no']
        nofwd = [e for e in self.enabled if not e.findtext('log-setting')]
        reach = log_destinations(self.root)
        dead = sorted({e.findtext('log-setting') for e in self.enabled if e.findtext('log-setting') and not reach['profiles'].get(e.findtext('log-setting'))})
        nowhere = [e for e in self.enabled if e.findtext('log-setting') in dead]
        # which log types each profile in use forwards (1.8.1): a rule's security profiles create threat / url / wildfire / data logs; a
        # profile that reaches a destination for traffic but not for those types keeps them on the firewall
        need = {}
        for e in self.enabled:
            p = e.findtext('log-setting')
            if not p or p in dead or p not in reach['by_type']:
                continue
            kinds = {'traffic'}
            if e.findtext('action') == 'allow':
                kinds |= {t for t, ks in LOG_KINDS.items() if any(self.rule_profiles(e, k) for k in ks)}
            for t in kinds:
                need.setdefault(p, {}).setdefault(t, []).append(e.get('name'))
        for e in self.root.iterfind('.//rulebase/decryption/rules/entry'):   # decryption logs come from the decryption rules
            p = e.findtext('log-setting')
            if p and e.findtext('disabled') != 'yes' and e.findtext('action') == 'decrypt' and p in reach['by_type'] and p not in dead:
                need.setdefault(p, {}).setdefault('decryption', []).append(e.get('name'))
        gaps = {p: {t: rs for t, rs in ts.items() if not reach['by_type'][p].get(t, {}).get('targets')} for p, ts in need.items()}
        gaps = {p: g for p, g in gaps.items() if g}
        ngap = sum(len(g) for g in gaps.values())
        filtered={p:sorted(t for t in ts if reach['by_type'][p].get(t,{}).get('filters')) for p,ts in need.items()}
        filtered={p:ts for p,ts in filtered.items() if ts}
        missing_end=[e.get('name') for e in self.enabled if e.find('log-end') is None]
        sent = {p: sorted(t for t, v in reach['by_type'][p].items() if v['targets']) for p in need}
        self.add('POL-LOGGING', A, 'Session-end log settings and configured forwarding destinations', 'high',
                 'review' if (filtered or missing_end) and not nolog and not nofwd and not nowhere and not gaps else 'pass' if not nolog and not nofwd and not nowhere and not gaps else 'partial' if len(nolog) + len(nofwd) + len(nowhere) + ngap <= 3 else 'fail',
                 ((f"no session-end log: {self.names(nolog)}. " if nolog else '') + (f"no log forwarding: {self.names(nofwd)}. " if nofwd else '')
                  + (f"{len(nowhere)} rule(s) reference profile(s) {', '.join(dead)} with no reachable destination resolved in this captured configuration ({reach['why']}); actual transmission, other paths and remote retention unverified. "
                     if nowhere else '')
                  + ''.join(f"profile '{p}' forwards {', '.join(sent[p]) or 'nothing'}; NOT {', '.join(f'{t} ({len(rs)} rule(s) reference relevant configuration)' for t, rs in g.items())}"
                            " - no destination resolved for these types in the assessed profile; actual generation, transmission and remote retention unverified. " for p, g in gaps.items())).strip()
                 or f"no captured session-end logging disablement; forwarding destinations resolve for assessed log types ({reach['why']}); actual transmission and collector receipt unverified",
                 'Enable Log at Session End and a log-forwarding profile on every rule, including the cleanup rule; forward every log type the rules create.')
        self.results[-1]['logging_assessment']=dict(filter_limited_types=filtered,log_end_missing=missing_end,log_end=[dict(rule=e.get('name'),field=setting(e,'log-end')) for e in self.enabled],default_interpretation='Not materialized: requires release/configuration-type/rule-context contract',receipt='not assessed')
        if filtered or missing_end:
            note='; custom filter coverage requires review' if filtered else ''
            note+='; session-end fields absent for '+', '.join(missing_end) if missing_end else ''
            self.results[-1]['evidence']+=note
            self.results[-1]['recorded_observation']+=note
        gstep, gcli = [], []
        for p, g in gaps.items():   # per log type: the line to tick, sent where the profile's traffic line goes
            ref = reach['by_type'][p].get('traffic') or next((v for v in reach['by_type'][p].values() if v['targets']), {'targets': []})
            cloud = any(x in ('Panorama', 'Strata Logging Service') for x in ref['targets'])
            sys_ = [x.split(' ', 1)[1] for x in ref['targets'] if x.startswith('syslog ')]
            to = ' and '.join(([f"tick Panorama/Cloud Logging ({', '.join(x for x in ref['targets'] if x in ('Panorama', 'Strata Logging Service'))})"] if cloud else [])
                              + ([f"add the syslog profile {', '.join(sys_)}"] if sys_ else [])) or 'tick Panorama/Cloud Logging or add a syslog profile'
            pre = 'shared ' if reach['where'].get(p) == 'shared' else ''
            for t in g:
                lines = reach['by_type'][p].get(t, {}).get('lines', [])
                gstep.append(f"Objects > Log Forwarding > {p} > the {t} line ({lines[0]}): {to}, as on the traffic line" if lines
                             else f"Objects > Log Forwarding > {p} > Add: log type {t}, filter All Logs, {to} as on the traffic line")
                if lines and any(x in ('Panorama', 'Strata Logging Service') for x in ref['targets']):
                    gcli.append(f"set {pre}log-settings profiles {q(p)} match-list {q(lines[0])} send-to-panorama yes")
        lfp = next(iter(reach['profiles']), '<log-forwarding-profile>')
        self.advise(([f"Enable Log at Session End on: {self.names(nolog, 12)}"] if nolog else [])
                    + ([f"Set the log-forwarding profile '{lfp}' on: {self.names(nofwd, 12)}"] if nofwd else [])
                    + ([f"The profile(s) {', '.join(dead)} send to Panorama / cloud logging, but {reach['why']}: enable cloud logging or add a syslog "
                        'server to every match list of the profile (see "Log forwarding - where the logs go").'] if nowhere else []) + gstep,
                    [f'set rulebase security rules {q(e.get("name"))} log-end yes' for e in nolog[:8]]
                    + [f'set rulebase security rules {q(e.get("name"))} log-setting {q(lfp)}' for e in nofwd[:8]] + gcli)
        last = self.enabled[-1] if self.enabled else None
        required = ('from', 'to', 'source', 'destination', 'application', 'service')
        optional = ('source-user', 'category', 'source-hip', 'destination-hip', 'hip-profiles')
        missing_cleanup = [field for field in required if last is not None and not m(last, field)]
        restricted = [field for field in required + optional if last is not None and m(last, field) and set(m(last, field)) != {'any'}]
        if last is not None:
            restricted += [field for field in ('negate-source', 'negate-destination') if last.findtext(field) == 'yes']
            restricted += ['schedule'] if last.find('schedule') is not None else []
            restricted += ['rule-type'] if last.findtext('rule-type') not in (None, 'universal') else []
        cleanup = last is not None and last.findtext('action') in BLOCK_ACTIONS and not restricted and not missing_cleanup
        logging = last.findtext('log-end') if last is not None else None
        self.add('POL-CLEANUP', A, 'Explicit deny-all cleanup rule at the bottom, logged', 'medium',
                 'info' if last is None else 'fail' if restricted or last.findtext('action') not in BLOCK_ACTIONS or logging == 'no' else 'untested' if missing_cleanup or logging != 'yes' else 'pass',
                 (f"last enabled rule: {last.get('name')} ({last.findtext('action')}); explicit session-end logging: {logging or 'not captured'}"
                  + (f"; restricted match fields: {', '.join(restricted)}" if restricted else '')
                  + (f"; missing required match evidence: {', '.join(missing_cleanup)}" if missing_cleanup else '')) if last is not None else 'no enabled security rules in the assessed configuration',
                 'Review full rule matching, policy order and logging requirements before changing the final rule; this is a configuration baseline, not an effective-policy simulation.')
        self.results[-1]['cleanup_assessment'] = dict(missing=missing_cleanup, restricted=restricted, explicit_log_end=logging, effective_policy='unverified')
        self.advise(['Review the final enabled rule, all match restrictions and session-end logging against the intended cleanup policy before any change.'])
        disabled = [e for e in self.rules if e.findtext('disabled') == 'yes']
        self.add('POL-DISABLED', A, 'Disabled security rules (housekeeping inventory)', 'low', 'info',
                 f"{len(disabled)} disabled: {self.names(disabled)}" if disabled else 'none',
                 'Review owner, reason and expiry; retain rules needed for rollback or a controlled change. No automatic deletion is recommended.')
        want = ['panw-highrisk-ip-list', 'panw-known-ip-list', 'panw-bulletproof-ip-list']
        directions = {w: {side: [e.get('name') for e in self.enabled
                                if e.findtext('action') in BLOCK_ACTIONS and e.findtext('negate-' + side) != 'yes'
                                and w in m(e, side)] for side in ('source', 'destination')} for w in want}
        limits = 'Explicit source and destination list references are shown separately. A rule that specifies both requires both conditions to match.'
        self.add('POL-EDL-BLOCK', A, 'Predefined malicious-IP list references by source and destination', 'high',
                 'review' if self.rules else 'info',
                 '; '.join(w + ': ' + '; '.join(side + ' references: ' + (', '.join(v[side]) or 'not observed')
                                               for side in ('source', 'destination')) for w, v in directions.items()) + '. ' + limits,
                 'Review expected malicious-IP coverage, each address direction, full rule matching and current list retrieval before deciding whether a rule change is needed.')
        self.results[-1].update(direction_references=directions, assessment_limits=limits, effective_policy='unverified')
        self.host_bits(A)

    def host_bits(self, A):
        """POL-HOST-BITS (1.8.1, firewall-fix lesson 18 Oct 2026): an address object written as an interface address with its mask
        (192.0.2.10/24 - a firewall address copied with its interface mask) is read by PAN-OS as the whole network, so a rule meant for one host
        covers the subnet. WARNING when the object is a firewall interface / service-route address or sits in the firewall's own-traffic
        rules; INFO for other objects with host bits set (often meant as one host, sometimes a deliberate network)."""
        import ipaddress
        from . import checks
        iface = set(checks.service_route_ips(self.root))
        for i in self.root.iterfind('.//network/interface//entry'):
            l3 = i.find('layer3') if i.find('layer3') is not None else i
            iface |= {(a.get('name') or '').split('/')[0] for a in l3.iterfind('ip/entry')}
        members = {}

        def expand(n, seen=()):
            if n in seen:
                return set()
            g = self.addr_groups.get(n)
            return set().union(*[expand(x, seen + (n,)) for x in m(g, 'static')]) if g is not None else {n}
        ipof = {n: (a.findtext('ip-netmask') or '').strip().split('/')[0] for n, a in self.addresses.items()}
        to_fw = set()   # rules TO the firewall itself (a destination is one of its addresses): management, VPN, own services
        for e in self.enabled:
            for side in ('source', 'destination'):
                for x in m(e, side):
                    for o in expand(x):
                        members.setdefault(o, set()).add(e.get('name'))
                        if side == 'destination' and ipof.get(o, o.split('/')[0]) in iface:
                            to_fw.add(e.get('name'))
        sources_to_fw = {o for e in self.enabled if e.get('name') in to_fw for x in m(e, 'source') for o in expand(x)}
        shared = {e.get('name') for e in self.root.iterfind('shared/address/entry')}
        warn, info = [], []
        for n, a in sorted(self.addresses.items()):
            v = (a.findtext('ip-netmask') or '').strip()
            if '/' not in v:
                continue
            try:
                itf = ipaddress.ip_interface(v)
            except ValueError:
                continue
            if itf.network.prefixlen == itf.network.max_prefixlen or itf.ip == itf.network.network_address:
                continue
            rules = sorted(members.get(n, set()))
            item = (n, v, str(itf.ip), str(itf.network), rules, n in shared)
            (warn if str(itf.ip) in iface or set(rules) & self.own or n in sources_to_fw else info).append(item)

        def say(x):
            return f"{x[0]} = {x[1]} matches the whole {x[3]}" + (f" (rules: {', '.join(x[4][:4])}{' +more' if len(x[4]) > 4 else ''})" if x[4] else ' (in no rule)')
        self.add('POL-HOST-BITS', A, 'Address-object subnet scope and intended use', 'medium',
                 'review' if warn or info else 'pass',
                 ('; '.join(say(x) + (' - a firewall address' if x[2] in iface else ' - a source of rules to the firewall itself' if x[0] in sources_to_fw
                                       else " - in the firewall's own-traffic rules") + ': the rules cover the whole subnet' for x in warn)
                  + ('; ' if warn and info else '') + '; '.join(say(x) + ' - host bits set' for x in info[:8])
                  + (f'; +{len(info) - 8} more' if len(info) > 8 else '')) or 'no address object with host bits set',
                 'Confirm whether each object represents one host or a deliberate subnet; preserve the intended access scope before proposing changes.')
        self.results[-1]['address_scope_observations'] = [dict(object=x[0], captured=x[1], matched_network=x[3], referenced_rules=x[4], intended_scope='unverified') for x in warn + info]
        self.advise([f"Review {x[0]}: captured {x[1]} matches {x[3]}. Confirm intended host/subnet scope and all references ({', '.join(x[4]) or 'none observed'}), including indirect use, before selecting any replacement. Canonical subnet notation preserves scope; a host prefix narrows access and needs an explicit requirement and rollback." for x in warn + info])

    def profiles_checks(self):
        A = 'Security profiles'
        allow_out = [e for e in self.allow if e.get('name') not in self.own]  # attachment inventory; no inferred Internet direction

        def missing(kind, rules):
            return [e for e in rules if not self.rule_profiles(e, kind) and e.get('name') not in self.own]

        av, av_unknown, av_basis = self.assessed_profiles('virus')
        weak_av = [f"{n}:{d.get('name')}" for n, p in av.items() for d in p.findall('decoder/entry') if d.findtext('action') in ('allow', 'alert')]
        for n, p in av.items():
            decoders = p.findall('decoder/entry')
            if not decoders or any(d.findtext('action') not in BLOCK_ACTIONS + ('allow', 'alert') for d in decoders):
                av_unknown[n] = 'decoder actions absent or content-default/unrecognised; effective actions unverified'
        miss = missing('virus', self.allow)
        self.add('PRF-ANTIVIRUS', A, 'Antivirus attachments and captured decoder actions', 'high',
                 'fail' if len(miss) > 2 else 'partial' if miss or weak_av else 'untested' if av_unknown else 'pass' if av else 'info',
                 ((f"rules without AV: {self.names(miss)}. " if miss else '') + (f"captured decoder actions allow/alert: {', '.join(weak_av[:8])}" if weak_av else '')
                  or ('referenced profiles resolve; captured decoder actions block; decoder completeness, WildFire/ML actions and effective inspection are not established' if av and not av_unknown else 'no blocking-action conclusion established'))
                 + (f"; unresolved action evidence: {', '.join(av_unknown)}" if av_unknown else '') + self.scope_note('virus'),
                 'Review captured normal, WildFire and ML actions separately against supported decoders, entitlement and the approved inspection policy. Preserve exceptions; an absent/default action needs its matching content evidence.')
        self.results[-1]['profile_assessment'] = dict(basis=av_basis, unresolved=av_unknown, effective_inspection='unverified',
            component_actions=[dict(profile=n,decoder=d.get('name'),actions={k:setting(d,k) for k in ('action','wildfire-action','mlav-action')},coverage='captured decoder only; supported decoder catalogue and per-flow applicability are separate') for n,p in av.items() for d in p.findall('decoder/entry')],
            file_models=[dict(profile=n,model=e.get('name'),action=setting(e,'mlav-policy-action')) for n,p in av.items() for e in p.findall('mlav-engine-filebased-enabled/entry')])
        self.attach_advice(miss, 'an antivirus profile')
        sp, dns_unknown, dns_basis = self.assessed_profiles('spyware')
        general=[]
        for name,profile in sp.items():
            for order,e in enumerate(profile.findall('rules/entry'),1):
                general.append(dict(profile=name,order=order,name=e.get('name'),severity=m(e,'severity'),category=e.findtext('category'),threat_name=e.findtext('threat-name'),action=[x.tag for x in _kids(e.find('action'))],exceptions_present=bool(profile.findall('threat-exception/entry')),coverage='ordered captured criteria; effective signature matching not assessed'))
        self.add('PRF-ANTISPYWARE-ACTIONS',A,'Captured general Anti-Spyware actions (separate from DNS)','medium','info',
                 f'{len(general)} referenced signature rules recorded; general threat actions, DNS actions and exceptions are separate. No overall signature-coverage verdict.',
                 'Review the ordered threat criteria, explicit actions, exceptions and matching content version against the approved policy.')
        self.results[-1]['profile_assessment']=dict(general_actions=general,basis=dict(dns_basis),unresolved=dict(dns_unknown),effective_inspection='unverified',scored=False)
        cats = ('pan-dns-sec-cc', 'pan-dns-sec-malware', 'pan-dns-sec-phishing', 'pan-dns-sec-grayware', 'pan-dns-sec-ddns', 'pan-dns-sec-recent', 'pan-dns-sec-parked')
        dns_entitlement=self.lic('dns_security')
        nodns = dns_entitlement is False
        observations, gaps, blocked, todo = [], [], [], []
        for name, profile in sp.items():
            path = 'botnet-domains/lists/entry' if nodns else 'botnet-domains/dns-security-categories/entry'
            entries = profile.findall(path)
            wanted = tuple(e.get('name') for e in entries) if nodns else cats
            if not wanted:
                dns_unknown[name] = 'local DNS signature actions not recorded'
            addresses = {k: profile.findtext('botnet-domains/sinkhole/'+k) for k in ('ipv4-address','ipv6-address')}
            if not any(v and v.strip() for v in addresses.values()):
                dns_unknown[name] = 'sinkhole address settings not recorded'
            rules = [r.get('name') for r in self.allow if name in self.rule_profiles(r, 'spyware')]
            for category in wanted:
                matches = [e for e in entries if e.get('name') == category]
                action = (matches[0].findtext('action') or '').strip() if len(matches) == 1 else None
                state = 'explicit sinkhole' if action == 'sinkhole' else 'explicit blocking; not sinkholing' if action == 'block' else 'explicit allow/alert' if action in ('allow','alert') else 'no single explicit action recorded'
                observations.append(dict(profile=name, category=category, action=action, interpretation=state,
                                         rules=rules, basis=dns_basis[name], sinkhole_addresses=addresses))
                if action in ('allow','alert'):
                    gaps.append(name+' '+dns_ui(category)+' ('+action+')');todo.append((name,category))
                elif action == 'block':
                    blocked.append(name+' '+dns_ui(category))
                elif action != 'sinkhole':
                    dns_unknown[name+' / '+str(category)] = 'no single recognised category/action entry recorded'
        miss = missing('spyware', self.allow)
        status = 'fail' if miss and not sp and not dns_unknown else 'partial' if miss or gaps else 'untested' if dns_unknown else 'review' if blocked else 'pass' if sp else 'info'
        text = ('not sinkholed: '+ '; '.join(gaps) if gaps else
                'blocking observed (distinct from sinkholing): '+ '; '.join(blocked) if blocked else
                'explicit sinkhole actions and addresses recorded in every assessed profile' if sp and not dns_unknown else
                'no complete explicit sinkhole address/action combination recorded')
        if miss:text += '; rules without anti-spyware: '+self.names(miss)
        if dns_unknown:text += '; unresolved DNS evidence: '+ '; '.join(k+': '+v for k,v in sorted(dns_unknown.items()))
        self.add('PRF-DNS-SINKHOLE', A,
                 'Local DNS signature sinkhole settings' if nodns else 'DNS Security category actions and sinkhole settings',
                 'high', status, text,
                 'Review each assessed profile and category. Preserve deliberate blocking; choose explicit sinkhole only where host-identification requirements justify it. Missing contents require evidence before a change.',
                 licence=self.part_offer(['dns_security'], 'DNS Security categories (cloud DNS analysis)') if nodns else None)
        self.results[-1]['profile_assessment'] = dict(basis=dns_basis, unresolved=dns_unknown, category_actions=observations,
            blocked_categories=blocked, cloud_categories_assessed=not nodns, cloud_entitlement=dns_entitlement, effective_inspection='unverified')
        self.results[-1]['observed'] = self.profile_observation('spyware', observations=observations)
        self.results[-1]['observed']['limits'] += ['Blocking is distinct from sinkholing. Configuration does not establish actual DNS responses or infected-host identification.']
        dns_steps = ([f"Configure an Anti-Spyware profile on the named rules as required by their applications and approved exceptions: {self.names(miss)}."] if miss else [])
        missing_addresses = sorted(name for name,profile in sp.items()
                                   if not any((profile.findtext('botnet-domains/sinkhole/'+key) or '').strip() for key in ('ipv4-address','ipv6-address')))
        if missing_addresses:
            dns_steps.append("Review the sinkhole address settings in Anti-Spyware profile(s) " + ', '.join(missing_addresses) + "; configure the addresses if sinkholing is required by the DNS policy.")
        if blocked:
            dns_steps.append('Retain the recorded Block actions unless the approved DNS policy requires sinkholing: ' + '; '.join(blocked) + '.')
        self.advise((dns_steps or ['Review the recorded DNS category actions against the intended Block or Sinkhole policy for the named profiles.'])
                    + [f"Anti-spyware profile '{name}' > DNS Policies: review {dns_ui(category)} ({'local signature source' if nodns else 'DNS Security'}); use an explicit sinkhole action only if required by the approved policy." for name,category in todo],
                    verify=['Review Threat logs for recorded DNS actions; configuration alone does not prove enforcement.'])
        vp, vp_unknown, vp_basis = self.assessed_profiles('vulnerability')
        weak_vp = []
        vp_coverage = {}
        vp_review = set()
        for n, p in vp.items():
            coverage = vulnerability_rule_coverage(p)
            vp_coverage[n] = coverage
            if coverage['exception_count']:
                vp_unknown[n] = 'captured exception entries require individual enablement, signature, action and IP-scope assessment'
                vp_review.add(n)
            for cell in coverage['selectors']:
                weak_vp.extend(f"{n}:{rule['rule']} ({rule['action']}; {cell['host']} {cell['severity']})"
                               for rule in cell['nonblocking'])
                if not cell['blocking_rule'] or cell['unresolved']:
                    vp_unknown.setdefault(n, 'complete ordered critical/high client/server blocking coverage not captured')
                    if p.findall('rules/entry'):
                        vp_review.add(n)
                if cell['conditional_nonblocking']:
                    vp_unknown.setdefault(n, 'conditional nonblocking criteria require review against the captured signature content and earlier rules')
                    vp_review.add(n)
        weak_vp = list(dict.fromkeys(weak_vp))
        miss = missing('vulnerability', self.allow)
        self.add('PRF-VULNERABILITY', A, 'Vulnerability attachments and captured critical/high actions', 'critical',
                 'fail' if weak_vp or len(miss) > 2 else 'partial' if miss else 'review' if vp_review else 'untested' if vp_unknown else 'pass' if vp else 'info',
                 ((f"configured critical/high non-blocking fallbacks: {', '.join(weak_vp[:6])}. " if weak_vp else '') + (f"rules without vulnerability protection: {self.names(miss)}" if miss else '')
                  or ('referenced profiles resolve; explicit blocking rules cover critical/high client and server selectors in configured order' if vp and not vp_unknown else 'no complete critical/high blocking conclusion established'))
                 + (f"; unresolved action evidence: {', '.join(vp_unknown)}" if vp_unknown else '') + self.own_missing('vulnerability'),
                 "Use the 'strict' profile or block (reset-both) critical/high/medium; attach to every allow rule, inbound especially.")
        self.results[-1]['profile_assessment'] = dict(basis=vp_basis, unresolved=vp_unknown, ordered_coverage=vp_coverage, effective_inspection='unverified')
        self.attach_advice(miss, 'a strict vulnerability protection profile')
        uf = self.profiles.get('url-filtering', {})
        used = {}
        for e in allow_out:
            for p in self.rule_profiles(e, 'url-filtering'):
                used.setdefault(p, []).append(e.get('name'))
        if self.template:   # the URL profiles of the group new rules get
            used = {p: ['profile group'] for p in self.used.get('url-filtering', set())}
        no_url = [e for e in allow_out if not self.rule_profiles(e, 'url-filtering')]
        # a profile's lists: defined in the configuration, else Palo Alto's predefined profile (contents from the firewall, the tech support
        # file or the carried observations); None = contents unknown -> NOT TESTED, never 'does not block' (18 Oct 2026: a firewall's 'default'
        # was reported as not blocking malware - 'default' blocks it)
        lists = {p: {a: m(uf[p], a) for a in URL_ACTIONS} if p in uf else self.predef_url.get(p) for p in used}
        unknown = sorted(p for p, v in lists.items() if v is None)
        pre = sorted(p for p, v in lists.items() if v is not None and p not in uf)
        lists = {p: v for p, v in lists.items() if v is not None}
        mal = {p: [c for c in URL_MALICIOUS if c not in v.get('block', [])] for p, v in lists.items()}
        sus = {p: [c for c in URL_SUSPICIOUS if c not in v.get('block', [])] for p, v in lists.items()}
        catalogue = self.url_category_inventory
        catalogue_complete = catalogue.get('complete') is True and bool(catalogue.get('categories'))
        known = set(catalogue['categories']) if catalogue_complete else {c for v in lists.values() for a in URL_ACTIONS for c in v.get(a, [])}
        unl = {p: sorted(known - {c for a in URL_ACTIONS for c in v.get(a, [])}) for p, v in lists.items()}
        note = ((f" · {', '.join(pre)}: Palo Alto predefined profile - {self.predef_basis}" if pre else '')
                + (f" · {', '.join(unknown)}: Palo Alto predefined profile, contents not in this source - not tested" if unknown else ''))

        def fix(p, cats, action='block'):
            """Steps + CLI to add categories to a profile; a predefined profile cannot be edited - clone it and attach the copy."""
            if p in uf:
                return [f"URL profile '{p}': {action} {', '.join(cats)}"], [f'set profiles url-filtering {q(p)} {action} [ {" ".join(q(c) for c in cats)} ]']
            new = f'{p}-best-practice'[:31]
            full = {a: list(v) for a, v in lists[p].items()}
            for a in full:
                if a != action:
                    full[a] = [c for c in full[a] if c not in cats]
            full[action] = list(dict.fromkeys(full.get(action, []) + cats))
            return ([f"URL profile '{p}' is Palo Alto's predefined profile and cannot be changed: clone it (Objects > Security Profiles > URL Filtering, "
                     f"select '{p}', Clone) as '{new}', set {action} on {', '.join(cats)} in the copy, then use '{new}' instead of '{p}' on: "
                     f"{', '.join(used.get(p, [])[:8])} (or in their profile group)"],
                    [f'set profiles url-filtering {q(new)} {a} [ {" ".join(q(c) for c in v)} ]' for a, v in full.items() if v])

        bad_mal = {p: v for p, v in mal.items() if v}
        self.add('PRF-URL-MALICIOUS', A, 'URL filtering: captured malicious-category actions', 'critical',
                 'fail' if bad_mal else 'untested' if unknown else 'pass' if lists else 'info',
                 ('; '.join(f"{p}: no explicit Block action recorded for {', '.join(v)}" for p, v in bad_mal.items()) + (f"; outbound rules without URL filtering: {self.names(no_url)}" if no_url else '')
                  or ('explicitly blocked in the assessed referenced URL profiles' if lists or not unknown else 'no URL profile with known contents')) + note,
                 'Review the captured referenced URL profiles against the category-specific vendor baseline and approved exceptions.')
        steps, cli = [], []
        for p, v in bad_mal.items():
            s1, c1 = fix(p, v)
            steps, cli = steps + s1, cli + c1
        self.advise(steps, cli)
        bad_sus = {p: v for p, v in sus.items() if v}
        detection = [dict(profile=p, category=c, actions=[a for a in URL_ACTIONS if c in v.get(a, [])], recommended='alert')
                     for p, v in lists.items() for c in URL_DETECTION]
        no_detection_logs = [x for x in detection if x['actions'] == ['allow']]
        unknown_detection = [x for x in detection if not x['actions'] or x['actions'] == ['none']]

        def how(p, cats):
            """What the profile does instead of block (1.7.2: alert = logged, not the same as allowed without a log)."""
            v, g = lists[p], {'alert': [], 'continue': [], 'allow': [], 'none': [], 'unset': []}
            for c in cats:
                g['alert' if c in v.get('alert', []) else 'continue' if c in v.get('continue', []) + v.get('override', [])
                  else 'allow' if c in v.get('allow', []) else 'none' if c in v.get('none', []) else 'unset'].append(c)
            return '; '.join(x for x in (f"on alert (logged, not blocked): {', '.join(g['alert'])}" if g['alert'] else '',
                                         f"continue / override (the user can click through): {', '.join(g['continue'])}" if g['continue'] else '',
                                         f"explicit Allow action: {', '.join(g['allow'])}" if g['allow'] else '',
                                         f"explicit None action: {', '.join(g['none'])}" if g['none'] else '',
                                         f"no explicit action recorded: {', '.join(g['unset'])}" if g['unset'] else '') if x)
        rules_of = lambda p: ', '.join(used[p][:4]) + (f" +{len(used[p]) - 4} more" if len(used[p]) > 4 else '')
        self.add('PRF-URL-SUSPICIOUS', A, 'URL filtering blocks grayware, dynamic DNS, newly registered, parked, compromised and other risky categories', 'high',
                 'fail' if any(len(v) > 3 for v in bad_sus.values()) else 'partial' if bad_sus or no_detection_logs else 'untested' if unknown or unknown_detection else 'pass' if lists else 'info',
                 (' | '.join(f"{p} ({rules_of(p)}): {how(p, v)}" for p, v in bad_sus.items())
                  or ('no blocking gaps in the assessed block-category baseline' if lists else 'no URL profile with known contents'))
                 + ('; detection-category logging settings: ' + '; '.join(x['profile'] + ' ' + x['category'] + '=' + ('/'.join(x['actions']) or 'no explicit action recorded') for x in detection) if detection else '')
                 + '; vendor recommendation for real-time-detection and browser-runtime-attack is Alert; stricter actions may be intentional, no automatic relaxation' + note,
                 'Review category-specific vendor recommendations and site requirements. Preserve deliberate stricter settings; detection categories do not require Block.')
        self.results[-1]['url_detection_observations'] = detection
        steps, cli = [], []
        for p, v in bad_sus.items():
            cats = [c for c in v if c != 'encrypted-dns']   # encrypted-dns gets its own measure-first step below
            if cats:
                s1, c1 = fix(p, cats)
                steps, cli = steps + s1, cli + c1
        doh = [p for p, v in bad_sus.items() if 'encrypted-dns' in v]
        if doh:   # 1.7.2: internal applications may use DNS over HTTPS / TLS - measure first, block in order of use
            rules = sorted({r for p in doh for r in used.get(p, []) if r != 'profile group'})
            use = (self.url_usage or {}).get('categories', {}).get('encrypted-dns') if self.url_usage is not None else None
            if use is None:
                steps.append('encrypted-dns (DNS over HTTPS / TLS): who uses it is not in this input (no URL log) - before blocking, look at the URL log for '
                             f"category encrypted-dns per rule for a week (rules: {', '.join(rules[:8])}) or analyse a stats dump; internal applications "
                             'may depend on it. Then block it rule by rule, starting where it is not used.')
            else:
                per = sorted(((use.get(r, {}).get('hits', 0), use.get(r, {}).get('devices', 0), r) for r in rules))
                zero = [r for h, _, r in per if not h]
                steps.append(f"encrypted-dns use ({self.url_usage.get('period', 'URL log')}): "
                             + ', '.join(f"{r} {h:,} hits / {d} devices" for h, d, r in per)
                             + (f" - block it first where it is not used ({', '.join(zero)})" if zero else '')
                             + (', then the rules with the fewest devices; the busiest last, once its devices and applications are known' if len(per) > len(zero) else ''))
        if no_detection_logs:
            steps.append('Review URL-log visibility and site requirements for captured Allow actions on ' + ', '.join(x['profile'] + ':' + x['category'] for x in no_detection_logs)
                         + '. The vendor recommends Alert for these detection categories; select an action only after checking intentional exceptions. Preserve deliberately stricter actions.')
        self.advise(steps, cli)
        bad_unl = {p: v for p, v in unl.items() if v}
        if catalogue_complete:
            category_text = ('; '.join(f"{p}: categories not explicitly set: {', '.join(v)}" for p, v in bad_unl.items())
                             or ('all captured catalogue categories explicitly set in the assessed profiles' if lists else 'no referenced URL profiles with captured actions'))
        else:
            category_text = ('; '.join(f"{p}: categories observed elsewhere but not explicitly set here: {', '.join(v)}" for p, v in bad_unl.items())
                             or 'no cross-profile setting omissions observed')
        self.add('PRF-URL-UNLISTED', A, 'URL category settings observed across referenced profiles', 'medium',
                 'review' if lists and (bad_unl or not catalogue_complete) else 'untested' if unknown else 'pass' if lists else 'info',
                 category_text
                 + (f"; compared with {len(known)} categories in the captured device catalogue" if catalogue_complete else '; comparison uses category settings observed across profiles')
                 + '; omitted actions are listed for policy review. Custom none settings are preserved.' + note,
                 'Review omitted category settings against the captured device catalogue and site policy; preserve intentional custom none settings.')
        self.results[-1]['url_category_observations'] = dict(actions=lists, differences=unl, catalogue_complete=catalogue_complete,
            catalogue_categories=sorted(known) if catalogue_complete else [], catalogue_basis=catalogue.get('basis') if catalogue_complete else 'cross-profile observations', unknown_profiles=unknown)
        self.advise(['Review custom-category definitions, intentional none actions, applicable vendor categories and site requirements before deciding whether any profile action should change.'])
        risk_actions = []
        for p, values in lists.items():
            for category in ('high-risk', 'medium-risk', 'low-risk'):
                actions = [action for action in URL_ACTIONS if category in values.get(action, [])]
                risk_actions.append(dict(profile=p, category=category, actions=actions,
                                         action_basis='captured action' if actions else 'no explicit action recorded',
                                         rules=used.get(p, [])))
        self.add('PRF-URL-RISK', A, 'URL risk-rating actions and site requirements', 'medium',
                 'review' if risk_actions else 'untested' if unknown else 'info',
                 '; '.join(x['profile'] + ' ' + x['category'] + ': ' + (', '.join(x['actions']) or x['action_basis']) for x in risk_actions)
                 + note if risk_actions else 'no explicit risk-rating actions recorded in the assessed profiles' + note,
                 'Review captured high/medium/low-risk actions against site requirements and URL logs. Alert/continue and targeted controls are vendor options; deliberate blocking may be appropriate. Confirm requirements and impact before tightening or relaxing access.')
        self.results[-1].update(risk_action_observations=risk_actions, finding_kind='site-policy review',
                               applicability='No required risk-rating action was established; no automatic category change is proposed.')
        self.advise(['Review the observed risk-rating actions, intended access policy and current URL logs before deciding whether a change is required. Preserve deliberate restrictions unless the owner approves a different policy.'])
        fb, fb_unknown, fb_basis = self.assessed_profiles('file-blocking')
        file_rules = [dict(profile=n, rule=r.get('name'), applications=m(r,'application'), file_types=m(r,'file-type'),
                           direction=r.findtext('direction'), action=r.findtext('action')) for n,p in fb.items() for r in p.findall('rules/entry')]
        miss = missing('file-blocking', allow_out)
        self.add('PRF-FILE-BLOCKING', A, 'File-blocking attachments and captured actions', 'medium',
                 'untested' if fb_unknown else 'info',
                 f"{len(fb)} referenced file-blocking profile(s); {len(file_rules)} captured action rule(s); {len(miss)} assessed allow rule(s) without an attachment. "
                 + ('Unresolved profiles: '+', '.join(fb_unknown)+'. ' if fb_unknown else '')
                 + 'Recorded actions are listed as Block, Continue or Alert.',
                 'Review the captured actions against required applications and file types; file-blocking overlap uses vendor action precedence, not row order.')
        self.results[-1]['profile_assessment'] = dict(basis=fb_basis, unresolved=fb_unknown, file_rules=file_rules,
            missing_attachment_rules=[r.get('name') for r in miss], effective_coverage='not assessed',
            action_precedence='Continue > Block > Alert for overlapping matches on PAN-OS8.1+; no effective-match evaluation performed')
        miss = missing('wildfire-analysis', self.allow)
        wf, wf_unknown, wf_basis = self.assessed_profiles('wildfire-analysis')
        wf_rules = [dict(profile=n, rule=r.get('name'), applications=m(r,'application'), file_types=m(r,'file-type'),
                         direction=r.findtext('direction'), analysis=r.findtext('analysis')) for n,p in wf.items() for r in p.findall('rules/entry')]
        self.add('PRF-WILDFIRE', A, 'WildFire attachments and captured analysis destinations', 'high',
                 'untested' if wf_unknown else 'info',
                 f"{len(wf)} referenced WildFire profile(s); {len(wf_rules)} captured analysis rule(s); {len(miss)} assessed allow rule(s) without an attachment. "
                 + ('Unresolved profiles: '+', '.join(wf_unknown)+'. ' if wf_unknown else '')
                 + 'Public-cloud, private-cloud and file-type selections are recorded separately; submissions and effective coverage require their own evidence.',
                 'Review recorded file types and destinations against the licensed capabilities and required design. Basic PE forwarding is included; expanded forwarding and private-cloud use have separate subscription requirements.',
                 licence=self.part_offer(['wildfire'], 'subscription-dependent file types and private-cloud capability') if self.lic('wildfire') is False else None)
        self.results[-1]['profile_assessment'] = dict(basis=wf_basis, unresolved=wf_unknown, analysis_rules=wf_rules,
            missing_attachment_rules=[r.get('name') for r in miss], submissions='not assessed', effective_coverage='not assessed',
            included_capability='basic PE forwarding', linked_checks=['cloud.wildfire', 'cloud.wildfire_history'])
        self.add('PRF-DEFAULT-GROUP', A, 'A profile group named "default" exists (new rules get protection automatically)', 'low',
                 'info', f"profile groups: {', '.join(self.groups) or 'none'}; this naming recommendation does not measure protection on existing rules",
                 'Create a best-practice profile group named "default".')
        if self.groups and 'default' not in self.groups:
            g0 = next(iter(self.groups))
            self.advise([f"Clone the profile group '{g0}' (Objects > Security Profile Groups > Clone) and name the copy 'default' - new rules then get it automatically."],
                        [f'set profile-group default {t} {q(p)}' for t in ('virus', 'spyware', 'vulnerability', 'url-filtering', 'file-blocking', 'wildfire-analysis',
                                                                          'data-filtering') for p in m(self.groups[g0], t)])

    def decryption(self):
        A = 'Decryption'
        dr = [e for e in self.vs.findall('rulebase/decryption/rules/entry') if e.findtext('disabled') != 'yes']
        fwd = [e for e in dr if e.find('type/ssl-forward-proxy') is not None and e.findtext('action') == 'decrypt']
        self.add('DEC-FORWARD-PROXY', A, 'SSL forward-proxy decryption rules', 'critical',
                 'fail' if not fwd and self.site_policy.get('require_decryption') else 'review',
                 f"{len(fwd)} enabled SSL forward-proxy decryption rule(s) configured",
                 'Review the effective policy and decryption logs against the site inspection requirements; apply approved exceptions and test business applications.')

    def network(self):
        A = 'Zones and network protection'
        if not self.zones:   # a template / day-one configuration: nothing to protect yet - say so instead of judging empty sets
            for cid, title, sev in (('NET-ZONE-PROTECTION', 'Zone protection on every zone (internet-facing first)', 'high'),
                                    ('NET-RECON-THRESHOLDS', 'Reconnaissance protection thresholds low enough to catch scans', 'medium'),
                                    ('NET-SPOOF', 'Spoofed source IPs dropped in zone protection', 'medium')):
                self.add(cid, A, title, sev, 'info', 'no zones in this configuration - zone protection profiles are not attached to anything yet', '')
            self._nat_any(A)
            return
        zp_all = {z.get('name'): z for z in self.dev.findall('network/profiles/zone-protection-profile/entry')}
        assignments = [dict(zone=n, raw_reference=z.findtext('network/zone-protection-profile'),
                            profile=(z.findtext('network/zone-protection-profile') or '').strip()) for n,z in self.zones.items()]
        for x in assignments:
            x['resolution'] = 'no attachment' if not x['profile'] else 'resolved' if x['profile'] in zp_all else 'definition absent from this input'
        noz = [x['zone'] for x in assignments if not x['profile']]
        unresolved = [x for x in assignments if x['profile'] and x['profile'] not in zp_all]
        zp = {x['profile']:zp_all[x['profile']] for x in assignments if x['resolution']=='resolved'}
        caveat = ('; unresolved zone-profile references: ' + ', '.join(x['zone']+'='+x['profile'] for x in unresolved)) if unresolved else ''
        assessment = dict(assignments=assignments, resolved_profiles=sorted(zp), unresolved=unresolved,
                          limit='Configuration presence does not establish effective packet enforcement.')
        def record():
            self.results[-1]['zone_profile_assessment'] = assessment
            self.results[-1]['observed'] = dict(items=[dict(object='zone-profile assignments',settings=assessment)],
                locators=['devices/entry/vsys/entry/zone/entry/network/zone-protection-profile','devices/entry/network/profiles/zone-protection-profile/entry'],
                limits=[assessment['limit']],source_keys=['config'],details_recorded=True)
        self.add('NET-ZONE-PROTECTION', A, 'Zone protection on every zone (internet-facing first)', 'high',
                 'fail' if any(n in self.internet for n in noz) else 'partial' if noz else 'untested' if unresolved else 'pass',
                 (f"zones without zone protection: {', '.join(noz)}" if noz else 'all zone attachments resolve to captured profile definitions') + caveat,
                 'Attach a zone-protection profile to every zone.')
        record()
        self.advise([f"Attach a zone protection profile ({', '.join(zp) or 'create one first'}) to: {', '.join(noz)} - internet-facing zones first."] if noz else [],
                    [f'set zone {q(z)} network zone-protection-profile {q(next(iter(zp), "<zone-protection-profile>"))}' for z in noz])
        loose, incomplete, scans = [], [], []
        kinds = {'8001':'TCP port scan','8002':'host sweep','8003':'UDP port scan'}
        for n,z in zp.items():
            entries=z.findall('scan/entry')
            for code,kind in kinds.items():
                matches=[e for e in entries if e.get('name')==code]
                if len(matches)!=1:
                    incomplete.append(n+' '+kind+': scan definition missing or duplicated')
                    continue
                scan=matches[0];raw_thr=scan.findtext('threshold');raw_iv=scan.findtext('interval')
                actions=[c.tag for c in _kids(scan.find('action'))]
                observation=dict(profile=n,scan=kind,threshold=raw_thr,interval=raw_iv,actions=actions)
                scans.append(observation)
                try:
                    thr,iv=int(raw_thr),int(raw_iv)
                    valid=2<=thr<=65535 and 2<=iv<=65535
                except (ValueError,TypeError):
                    thr=iv=None;valid=False
                action_known=len(actions)==1 and actions[0] in ('allow','alert','block','block-ip')
                limit = self.site_policy.get('recon_max_events_per_second')
                if (valid and isinstance(limit,(int,float)) and limit>0 and thr/iv>limit) or (self.site_policy.get('require_recon_blocking') and action_known and actions[0] in ('allow','alert')):
                    loose.append(n+' '+kind+': '+str(raw_thr)+' per '+str(raw_iv)+' s ('+('/'.join(actions) or 'action absent')+')')
                if not valid or not action_known:
                    incomplete.append(n+' '+kind+': threshold, interval or action incomplete/unrecognized')
        self.add('NET-RECON-THRESHOLDS', A, 'Reconnaissance protection thresholds low enough to catch scans', 'medium',
                 'partial' if loose else 'untested' if unresolved or incomplete else 'info' if not zp else 'pass' if self.site_policy.get('recon_max_events_per_second') or self.site_policy.get('require_recon_blocking') else 'review',
                 ('; '.join(loose) or ('captured reconnaissance settings recorded; compare with the supplied site requirements' if zp and not incomplete and not unresolved else 'no complete set of explicit reconnaissance settings recorded'))
                 + caveat + ('; '+ '; '.join(incomplete) if incomplete else ''),
                 'Review scan settings against representative site traffic and explicit availability/detection requirements before changing them.')
        record();self.results[-1]['recon_assessment']=dict(scans=scans,incomplete=incomplete,baseline_events_per_second=self.site_policy.get('recon_max_events_per_second'),baseline_basis='explicit site requirement' if self.site_policy else 'no site threshold supplied; unscored review')
        self.advise(['Review the named scan settings: '+('; '.join(loose+incomplete) or 'no explicit out-of-baseline scan recorded')+'. Preserve suitable settings and approved exceptions; confirm the site baseline before selecting a change.'])
        self.results[-1]['observed']['items'].append(dict(object='captured reconnaissance settings',settings=self.results[-1]['recon_assessment']))
        nospoof=[n for n,z in zp.items() if z.findtext('discard-ip-spoof')!='yes']
        self.add('NET-SPOOF', A, 'Spoofed source IPs dropped in zone protection', 'medium',
                 'partial' if nospoof else 'untested' if unresolved else 'info' if not zp else 'pass',
                 (f"spoofed-IP discard not explicitly enabled in: {', '.join(nospoof)}" if nospoof else 'explicitly enabled in every resolved attached profile' if zp else 'no resolved attached profile assessed')+caveat,
                 'Enable Spoofed IP address discard.')
        record();self.results[-1]['observed']['items'].append(dict(object='spoof discard settings',settings={n:z.findtext('discard-ip-spoof') for n,z in zp.items()}))
        self.advise([f"Enable 'Spoofed IP address' discard in: {', '.join(nospoof)}"] if nospoof else [],
                    [f'set network profiles zone-protection-profile {q(n)} discard-ip-spoof yes' for n in nospoof])
        self._nat_any(A)

    def _nat_any(self, A):
        nat_any = [e for e in self.vs.findall('rulebase/nat/rules/entry') if e.findtext('disabled') != 'yes'
                   and set(m(e, 'from')) & self.internet and e.find('destination-translation') is not None and (e.findtext('service') or '') == 'any']
        self.add('NET-NAT-ANY', A, 'Inbound NAT publishes specific services, not ANY', 'medium', 'pass' if not nat_any else 'partial',
                 f"{len(nat_any)} inbound NAT rule(s) with service ANY: {self.names(nat_any)}" if nat_any else 'none',
                 'Limit destination NAT to the published service ports.')
        self.advise([f"Set the published service (for example service-https) on: {self.names(nat_any, 15)}",
                     'The security rule still decides what passes - the NAT service narrows what is translated.'],
                    [f'set rulebase nat rules {q(e.get("name"))} service <service>' for e in nat_any])
        # NET-VPN-CRYPTO (1.9.0): weak IKE / IPsec algorithms in the profiles the VPNs use ('default' when none is set; ikev2-preferred
        # gateways can fall back to IKEv1, so both profiles count)
        net = self.dev.find('network')
        ike = {e.get('name'): e for e in net.iterfind('ike/crypto-profiles/ike-crypto-profiles/entry')} if net is not None else {}
        ips = {e.get('name'): e for e in net.iterfind('ike/crypto-profiles/ipsec-crypto-profiles/entry')} if net is not None else {}
        def crypto_state(profile, kind, protocol='ikev2'):
            encryption = set(m(profile, 'encryption' if kind == 'IKE' else 'esp/encryption'))
            hashing = set(m(profile, 'hash' if kind == 'IKE' else 'esp/authentication'))
            dh = set(m(profile, 'dh-group')) or {profile.findtext('dh-group') or ''}
            values = {'encryption': encryption, 'hash/authentication': hashing, 'DH': dh}
            allowed = {'encryption': {'aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc', 'aes-128-gcm', 'aes-256-gcm'},
                       'hash/authentication': {'sha256', 'sha384', 'sha512'}, 'DH': {'group14', 'group15', 'group16', 'group19', 'group20', 'group21'}}
            if kind == 'IPsec' and encryption and all(v.endswith('-gcm') for v in encryption):
                allowed['hash/authentication'].add('none')
            gcm = bool(encryption & {'aes-128-gcm', 'aes-256-gcm'})
            if kind == 'IKE' and gcm and all(v.endswith('-gcm') for v in encryption):
                allowed['hash/authentication'].add('non-auth')
            bad = sorted({v for xs in values.values() for v in xs if v.lower() in WEAK_CRYPTO})
            if kind == 'IPsec' and 'null' in encryption:
                allowed['encryption'].add('null')
                bad.append('null encryption (no encryption)')
            if kind == 'IPsec' and 'none' in hashing and encryption and not all(v.endswith('-gcm') for v in encryption):
                bad.append('no authentication with non-GCM encryption')
            incomplete = [k for k, xs in values.items() if not xs or not xs <= allowed[k] and not xs & WEAK_CRYPTO]
            # Mixed known/unknown algorithms remain incomplete, including beside a weak value.
            incomplete += [k for k, xs in values.items() if xs - allowed[k] - WEAK_CRYPTO and k not in incomplete]
            if kind == 'IKE' and gcm:
                if protocol != 'ikev2':
                    bad.append('AES-GCM requires IKEv2')
                version = re.match(r'^(\d+)\.(\d+)(?:\.(\d+))?', self.root.get('detail-version') or self.root.get('version') or '')
                if not version or version.group(3) is None and version.group(1, 2) == ('10', '0'):
                    incomplete.append('PAN-OS availability of IKE AES-GCM')
                elif tuple(int(v or 0) for v in version.groups()) < (10, 0, 3):
                    bad.append('IKE AES-GCM requires PAN-OS 10.0.3 or later')
                if hashing and hashing != {'non-auth'}:
                    bad.append('IKE AES-GCM requires non-auth authentication')
                expected = {'aes-128-gcm': {'group19'}, 'aes-256-gcm': {'group20'}}
                if len(encryption) != 1 or dh != expected.get(next(iter(encryption)), set()):
                    incomplete.append('vendor-recommended IKE GCM/DH combination')
            elif kind == 'IKE' and 'non-auth' in hashing:
                bad.append('non-auth without IKE AES-GCM')
            return bad, incomplete
        weak, seen, unknown, fixes = [], 0, [], []
        for g in (net.iterfind('ike/gateway/entry') if net is not None else []):
            if g.findtext('disabled') == 'yes':
                continue
            seen += 1
            ver = (g.findtext('protocol/version') or 'ikev1').strip()
            for k in (['ikev2'] if ver == 'ikev2' else ['ikev1'] if ver == 'ikev1' else ['ikev2', 'ikev1']):
                prof = (g.findtext(f'protocol/{k}/ike-crypto-profile') or 'default').strip()
                pe = ike.get(prof)
                if pe is None:
                    unknown.append(f"IKE profile {prof}")
                    continue
                bad_, incomplete = crypto_state(pe, 'IKE', k)
                if incomplete:
                    unknown.append(f"IKE profile {prof}: missing/unrecognised {', '.join(incomplete)}")
                if bad_:
                    weak.append(f"gateway {g.get('name')} ({k}{' fallback' if ver == 'ikev2-preferred' and k == 'ikev1' else ''}): IKE profile {prof} allows {', '.join(bad_)}")
                    fixes.append(('gw', g.get('name'), k, ver, prof, (g.findtext('protocol/ikev2/ike-crypto-profile') or '').strip()))
        for t in (net.iterfind('tunnel/ipsec/entry') if net is not None else []):
            if t.findtext('disabled') == 'yes' or t.find('auto-key') is None:
                continue
            seen += 1
            prof = (t.findtext('auto-key/ipsec-crypto-profile') or 'default').strip()
            pe = ips.get(prof)
            if pe is None:
                unknown.append(f"IPsec profile {prof}")
                continue
            bad_, incomplete = crypto_state(pe, 'IPsec')
            if incomplete:
                unknown.append(f"IPsec profile {prof}: missing/unrecognised {', '.join(incomplete)}")
            if bad_:
                weak.append(f"tunnel {t.get('name')}: IPsec profile {prof} allows {', '.join(bad_)}")
                fixes.append(('tnl', t.get('name'), '', '', prof, ''))
        self.add('NET-VPN-CRYPTO', A, 'VPN crypto profiles allow no weak algorithms (null encryption, DES / 3DES, MD5 / SHA-1, DH groups 1 / 2 / 5)', 'high',
                 'info' if not seen else 'fail' if weak else 'untested' if unknown else 'pass',
                 ('; '.join(weak) if weak else 'complete algorithm assessment not established' if unknown else f"{seen} VPN gateway(s) / tunnel(s): referenced profiles resolve and captured algorithms meet the assessed baseline; negotiated state unverified" if seen else 'no site-to-site VPN')
                 + (f"; unresolved algorithm evidence: {', '.join(sorted(set(unknown)))}" if unknown else ''),
                 'Use AES-GCM (or AES-CBC with SHA-256+) and DH group 19 / 20 (14 at least); both VPN peers must change together.')
        self.results[-1]['crypto_assessment'] = dict(unresolved=sorted(set(unknown)), negotiated_state='unverified')
        strong_ike = {k: sorted(n for n, pe in ike.items() if crypto_state(pe, 'IKE', k) == ([], [])) for k in ('ikev1', 'ikev2')}
        strong_ips = sorted(n for n, pe in ips.items() if crypto_state(pe, 'IPsec') == ([], []))
        vsteps, vcli = [], []
        for kind, name, k, ver, prof, v2 in fixes:   # attach a strong profile - editing Palo Alto's 'default' would change every VPN that uses it
            if kind == 'gw' and ver == 'ikev2-preferred' and k == 'ikev1':
                candidates = strong_ike['ikev1']
                good = v2 if v2 in candidates else (candidates[0] if candidates else '')
                vsteps.append(f"Network > IKE Gateways > {name} > Advanced Options: set IKE version to IKEv2 only when the peer supports it; otherwise give the IKEv1 "
                              f"section a compatible strong CBC profile{' (' + good + ')' if good else ''}; AES-GCM cannot be assigned to IKEv1 - both peers in one change window")
                if good:
                    vcli.append(f"set network ike gateway {q(name)} protocol ikev1 ike-crypto-profile {q(good)}")
            elif kind == 'gw':
                candidates = strong_ike[k]
                vsteps.append(f"Network > IKE Gateways > {name}: review a compatible strong {k} profile instead of {prof}" + (f" (captured candidates: {', '.join(candidates[:3])})" if candidates else
                              ' - IKEv2 AES-256-GCM uses non-auth/group20; IKEv1 requires a compatible CBC/hash profile') + ' - verify peer support and both peers in one change window')
            else:
                vsteps.append(f"Network > IPSec Tunnels > {name}: use a strong IPsec profile instead of {prof}" + (f" (existing: {', '.join(strong_ips[:3])})" if strong_ips else
                              " - create one (AES-256-GCM, DH group 20)") + ' - both peers in one change window; the tunnel renegotiates')
                if strong_ips:   # the profile named like the tunnel's peer first, then the 256-bit one
                    tok = re.split(r'[_\-. ]', name)[0].lower()
                    pick = sorted(strong_ips, key=lambda n: (tok not in n.lower(), '256' not in n, n))[0]
                    vcli.append(f"set network tunnel ipsec {q(name)} auto-key ipsec-crypto-profile {q(pick)}")
        self.advise(list(dict.fromkeys(vsteps)), vcli)
        self.vpn_inbound(A)

    def vpn_inbound(self, A):
        """Inventory candidate IKE rules; incomplete matching cannot certify peer initiation."""
        import ipaddress
        groups = app_groups(self.root)
        filters = {e.get('name') for e in self.root.iterfind('.//application-filter/entry')}
        zone_of = {i: z.get('name') for z in self.vs.iterfind('zone/entry') for i in m(z, 'network/layer3')}
        services = {e.get('name'): e for e in self.root.iterfind('.//service/entry')}
        service_groups = {e.get('name'): m(e, 'members') for e in self.root.iterfind('.//service-group/entry')}
        def service_candidate(names, seen=()):
            matches, unknown = [], []
            for name in names or ['any']:
                if name in ('any', 'application-default'):
                    matches.append(name)
                elif name in service_groups and not service_groups[name]:
                    unknown.append(name + ' (empty service group)')
                elif name in service_groups and name not in seen:
                    hit, missing = service_candidate(service_groups[name], seen + (name,))
                    matches += hit
                    unknown += missing
                elif name in services:
                    if _port_has(services[name].findtext('protocol/udp/port'), 500):
                        matches.append(name + ' (UDP/500)')
                else:
                    unknown.append(name)
            return matches, unknown
        def address_candidate(names, ip):
            if not names or ip is None:
                return True
            uncertain = False
            for value in addr_values(self.root, names):
                if value == 'any':
                    return True
                try:
                    if '-' in value and '/' not in value:
                        lo, hi = (ipaddress.ip_address(v.strip()) for v in value.split('-', 1))
                        if lo <= ip <= hi:
                            return True
                    elif ip in ipaddress.ip_network(value, strict=False):
                        return True
                except ValueError:
                    uncertain = True
            return uncertain
        gateways = []
        for gateway in self.dev.iterfind('network/ike/gateway/entry'):
            if gateway.findtext('disabled') == 'yes':
                continue
            peer = gateway.findtext('peer-address/ip') or gateway.findtext('peer-address/fqdn') or 'dynamic/not captured'
            local = gateway.findtext('local-address/ip') or 'not captured'
            zone = zone_of.get(gateway.findtext('local-address/interface'))
            try:
                peer_ip = ipaddress.ip_address(peer.split('/')[0])
                local_ip = ipaddress.ip_address(sorted(addr_values(self.root, [local]))[0].split('/')[0])
            except (ValueError, IndexError):
                peer_ip, local_ip = None, None
            candidates = []
            for position, rule in enumerate(self.rules, 1):
                if rule.findtext('disabled') == 'yes':
                    continue
                if zone and not all('any' in m(rule, side) or zone in m(rule, side) for side in ('from', 'to')):
                    continue
                if (rule.findtext('negate-source') != 'yes' and not address_candidate(m(rule, 'source'), peer_ip)) or (rule.findtext('negate-destination') != 'yes' and not address_candidate(m(rule, 'destination'), local_ip)):
                    continue
                apps = rule_apps(rule, groups)
                unresolved = sorted(x for x in m(rule, 'application') if x in filters or (x in groups and not rule_apps(rule, groups)))
                if apps and not apps.intersection({'ike', 'any'}) and not unresolved:
                    continue
                matched, unknown = service_candidate(m(rule, 'service'))
                if not matched and not unknown:
                    continue
                candidates.append(dict(rule=rule.get('name'), position=position, action=rule.findtext('action') or 'not captured',
                                       services=matched, unresolved_services=unknown, application_references=m(rule, 'application'),
                                       source_users=m(rule, 'source-user'), schedule=rule.findtext('schedule'),
                                       negated_source=rule.findtext('negate-source') == 'yes', negated_destination=rule.findtext('negate-destination') == 'yes'))
            observed = self.vpn_state.get(gateway.get('name')) if self.vpn_state else None
            gateways.append(dict(gateway=gateway.get('name'), peer=peer, local=local, zone=zone,
                                 candidate_rules=candidates, linked_tunnel_state=observed))
        limits = 'Configured gateway peers and candidate IKE/UDP500 policy references are listed for review.'
        self.add('NET-VPN-INBOUND', A, 'VPN peer initiation: captured policy candidates', 'high', 'review' if gateways else 'info',
                 ('; '.join(x['gateway'] + ': peer ' + x['peer'] + ' -> ' + x['local'] + '; candidate rules: '
                            + (', '.join(r['rule'] + ' [' + r['action'] + '; ' + ', '.join(r['services'] + r['unresolved_services']) + ']'
                                         for r in x['candidate_rules']) or 'none in this limited scan') for x in gateways)
                  if gateways else 'no enabled IKE gateway observed') + '. ' + limits,
                 'Review current IKE negotiations, complete security-policy matching and traffic logs for the captured peer and gateway before deciding whether an inbound rule change is required. A tunnel fault does not establish a policy cause.')
        self.results[-1].update(gateway_candidates=gateways, assessment_limits=limits, effective_policy='unverified')
        self.advise(['Review the named peer/gateway, current IKE state, full match conditions and policy-match/traffic evidence before any rule change. Treat linked tunnel observations separately from the cause.'])

    def remote_access(self):
        A = 'Remote access (GlobalProtect)'
        gws = [e for g in self.root.iter('global-protect-gateway') for e in g.findall('entry')]
        if not gws:
            self.add('GP-PRESENT', A, 'GlobalProtect configured', 'low', 'info', 'no GlobalProtect gateway in this config', '-')
            return
        split = []
        for gw in gws:
            for st in gw.iter('split-tunneling'):
                routes = m(st, 'access-route')
                if routes and '0.0.0.0/0' not in routes:
                    split.append(f"{gw.get('name')} ({len(routes)} internal routes, no 0.0.0.0/0)")
        self.add('GP-FULL-TUNNEL', A, 'VPN routing and off-site inspection requirements', 'high',
                 'fail' if split and self.site_policy.get('require_full_tunnel') else 'review',
                 ("split tunnel: " + '; '.join(split) + '. Traffic outside the included routes may use another path; confirm effective client routes and alternative inspection.')
                 if split else 'no included split routes detected here; effective client routing and alternative inspection require confirmation',
                 'Compare the included/excluded routes and any cloud inspection against the customer policy. Fail only when an explicit full-tunnel requirement is unmet.')
        self.gp_auth(A)
        hip = self.vs.findall('profiles/hip-profiles/entry') + self.vs.findall('hip-profiles/entry')
        names = {p.get('name') for p in hip}
        matched = [r.get('name') for r in self.allow if names & set(m(r, 'source-hip') + m(r, 'hip-profiles'))]
        self.add('GP-HIP', A, 'HIP configuration and policy references', 'medium',
                 'fail' if self.site_policy.get('require_hip') and not matched else 'review',
                 f"{len(hip)} HIP profile(s); referenced by {len(matched)} enabled allow rule(s): {', '.join(matched) or 'none'}; effective VPN enforcement and bypass paths are unverified",
                 'Verify HIP match expressions, VPN rule order, bypass rules and actual endpoint match logs against the customer posture requirements.')

    def _auth_targets(self):
        """{profile name: (element, 'shared ' or '')} and {sequence name: [profile names]} - shared and vsys."""
        profs, seqs = {}, {}
        for loc, base in (('', self.vs), ('shared ', self.root.find('shared'))):
            if base is None:
                continue
            for e in base.findall('authentication-profile/entry'):
                profs.setdefault(e.get('name'), (e, loc))
            for e in base.findall('authentication-sequence/entry'):
                seqs.setdefault(e.get('name'), m(e, 'authentication-profiles'))
        return profs, seqs

    @staticmethod
    def _method(e):
        methods = [c.tag for c in _kids(e.find('method'))]
        if len(methods) != 1:
            return 'authentication method absent or ambiguous', 'unresolved'
        k = methods[0]
        return {'local-database': 'local database', 'saml-idp': 'SAML', 'tacplus': 'TACACS+', 'cloud': 'Cloud Authentication Service'}.get(k, k.upper() if k in ('ldap', 'radius') else k), k

    def gp_auth(self, A):
        """GP-MFA and GP-LOCKOUT from the configuration (18 Oct 2026: GP-MFA was 'check by hand' although the config shows local-database
        and LDAP profiles without MFA; a local-database VPN profile with over a thousand failed internet logins a month had no lockout). Paths = every portal /
        gateway client authentication -> profile or sequence -> profiles. Additional profile Factors are not enforced for GP. A client certificate is assessed only when explicitly
        required on that portal / gateway in addition to the password. SAML / RADIUS / TACACS+ / CAS: MFA and lockout live at the identity
        provider - not visible here. LDAP / Kerberos: the directory's own lockout policy applies too (not visible here)."""
        profs, seqs = self._auth_targets()
        paths, unresolved, uncertain_cert, ignored_factors = [], [], set(), []
        certificate_profiles = {e.get('name') for e in self.root.iterfind('.//certificate-profile/entry') if e.findall('CA/entry')}
        for kind in ('portal', 'gateway'):
            for g in self.root.iter(f'global-protect-{kind}'):
                for ent in g.findall('entry'):
                    clients = list(ent.iter('client-auth'))
                    if not clients:
                        unresolved.append(f'{kind} {ent.get("name")}: client authentication contents not captured')
                    for ca in clients:
                        if not ca.findall('entry'):
                            unresolved.append(f'{kind} {ent.get("name")}: client authentication entries absent')
                    cert_ref = (ent.findtext('portal-config/certificate-profile') if kind == 'portal' else ent.findtext('certificate-profile')) or ''
                    cert = cert_ref in certificate_profiles
                    for ca in ent.iter('client-auth'):
                        for c in ca.findall('entry'):
                            ref = c.findtext('authentication-profile') or ''
                            requirement = c.findtext('user-credential-or-client-cert-required')
                            where = f"{kind} {ent.get('name')} ({c.get('name')}{', sequence ' + ref if ref in seqs else ''})"
                            if cert_ref and (not cert or requirement not in ('yes', 'no')):
                                uncertain_cert.add(where)
                            for pn in (seqs[ref] or ['']) if ref in seqs else [ref]:
                                pe, loc = profs.get(pn, (None, ''))
                                if pe is None:
                                    unresolved.append(f'{where}: authentication reference {pn or "<absent>"} unresolved')
                                    continue
                                lab, key = self._method(pe)
                                if key == 'unresolved':
                                    unresolved.append(f'{where}: profile {pn} authentication method absent or ambiguous')
                                    continue
                                mfa = (pe.findtext('multi-factor-auth/mfa-enable') or 'no') == 'yes'
                                if mfa:
                                    ignored_factors.append(f'{where}: additional Factors flag is not enforced for GlobalProtect authentication')
                                paths.append((where, pn, pe, loc, lab, key,
                                              'client certificate required with password in captured configuration' if cert and requirement == 'no' else ''))
        if not paths:
            self.add('GP-MFA', A, 'GlobalProtect login uses MFA (SAML / RADIUS with MFA) or client certificates', 'critical', 'manual',
                     'no authentication profile found for the portal / gateway in this configuration - check by hand',
                     'Enforce MFA for every VPN login (SAML to Entra ID with Conditional Access, or certificate + password).')
            self.add('GP-LOCKOUT', A, 'GlobalProtect authentication lockout settings', 'high', 'untested',
                     '; '.join(unresolved) or 'No applicable authentication profile resolved in the captured configuration',
                     'Resolve every portal/gateway authentication reference and provider policy before assessing lockout; actual enforcement remains unverified.')
            return
        weak = [x for x in paths if x[5] in ('local-database', 'ldap', 'kerberos') and not x[6] and x[0] not in uncertain_cert]
        idp = [x for x in paths if x[5] not in ('local-database', 'ldap', 'kerberos') and not x[6]]
        desc = lambda x: f"{x[0]}: {x[1]} ({x[4]}, {x[6] or ('certificate requirement unresolved' if x[0] in uncertain_cert else 'no locally verified second factor')})"
        self.add('GP-MFA', A, 'GlobalProtect login uses MFA (SAML / RADIUS with MFA) or client certificates', 'critical',
                 'fail' if weak else 'manual' if idp or unresolved or uncertain_cert else 'pass',
                 '; '.join([desc(x) for x in paths] + unresolved + ignored_factors)
                 + '; provider MFA, cookie/session paths and actual authentication enforcement require separate verification',
                 'Enforce MFA for every VPN login (SAML to Entra ID with Conditional Access, or certificate + password).')
        names = sorted({x[1] for x in weak})
        self.advise([f"Verify every portal/gateway login path using {q(n)}. For a confirmed password-only path, configure supported provider-enforced SAML or RADIUS MFA, or require a resolved client certificate profile in addition to the password. Validate successful and rejected logins before rollout; Authentication Profile additional Factors do not protect GlobalProtect." for n in names])
        nolock = {}
        invalid_lockout = set()
        for x in paths:
            if x[5] in ('local-database', 'ldap', 'kerberos'):
                raw_fa = x[2].findtext('lockout/failed-attempts')
                raw_lt = x[2].findtext('lockout/lockout-time')
                try:
                    fa = int(raw_fa) if raw_fa is not None else 0
                    if not 0 <= fa <= 10 or raw_lt is not None and not 0 <= int(raw_lt) <= 60:
                        raise ValueError('captured setting outside documented range')
                except (ValueError, TypeError):
                    invalid_lockout.add(x[1])
                    unresolved.append(f'{x[0]}: profile {x[1]} has malformed or out-of-range captured lockout settings (failed attempts {raw_fa!r}; lockout minutes {raw_lt!r})')
                    continue
                if fa <= 0:
                    nolock.setdefault(x[1], x)
        local = [x for x in nolock.values() if x[5] == 'local-database']
        direct = [x for x in nolock.values() if x[5] != 'local-database']
        provider = [x for x in paths if x[5] not in ('local-database','ldap','kerberos')]
        positive = [x for x in paths if x[5] in ('local-database','ldap','kerberos') and x[1] not in nolock and x[1] not in invalid_lockout]
        status = 'fail' if local else 'partial' if direct else 'untested' if unresolved or provider else 'pass'
        details = [f"{x[1]} ({x[4]}) has no explicit positive failed-attempts setting" for x in local + direct]
        details += [f"{x[1]}: explicit failed attempts {x[2].findtext('lockout/failed-attempts')}; lockout minutes {x[2].findtext('lockout/lockout-time') or 'not captured'}" for x in positive]
        details += unresolved
        if provider:details.append('Provider-controlled lockout policy is outside this captured configuration and remains unverified: '+', '.join(sorted({x[1] for x in provider})))
        if direct:details.append('LDAP/Kerberos directory policy is separately unverified')
        details.append('Captured settings do not prove actual lockout enforcement; zero-time behaviour is not newly inferred')
        self.add('GP-LOCKOUT', A, 'GlobalProtect authentication lockout settings', 'high', status,
                 '; '.join(details),
                 'Review every resolved local/directory profile and unresolved reference; align explicit lockout settings with site policy and separately verify provider enforcement.')
        self.advise([f"Authentication profile {q(x[1])} (Device > Authentication Profile > {x[1]} > Advanced > Account Lockout): Failed Attempts 5, "
                     "Lockout Time 30 minutes (example - align with your password policy)" for x in local + direct],
                    [f"set {x[3]}authentication-profile {q(x[1])} lockout failed-attempts 5 lockout-time 30" for x in local + direct],
                    verify=['Read back each named authentication profile under Advanced > Account Lockout and resolve every sequence member.',
                            'Only with administrator authorization, use a controlled account to confirm successful login, rejection after the approved failed-attempt limit and the expected recovery; check the provider policy separately.'])

    def admin_auth(self):
        """Resolve captured account/global paths without claiming tested enforcement."""
        A = 'Management and device'
        lk = self.root.find('.//deviceconfig/setting/management/admin-lockout')
        ap = (self.root.findtext('.//deviceconfig/system/authentication-profile') or '').strip()
        profs, seqs = self._auth_targets()
        global_fields=dict(failed_attempts=setting(lk,'failed-attempts',0,10),lockout_time=setting(lk,'lockout-time',0,60))
        paths=[]
        assignments=[('external administrators',ap,False)] if ap else []
        assignments += [(e.get('name'),(e.findtext('authentication-profile') or '').strip(),e.findtext('client-certificate-only')=='yes') for e in self.root.findall('mgt-config/users/entry')]
        for account,ref,cert_only in assignments:
            for name in (seqs.get(ref) or ['']) if ref in seqs else [ref]:
                pe,loc=profs.get(name,(None,''))
                method,key=self._method(pe) if pe is not None else ('local password' if not ref else 'reference not resolved','local' if not ref else 'unresolved')
                fields=dict(failed_attempts=setting(pe.find('lockout') if pe is not None else None,'failed-attempts',0,10),lockout_time=setting(pe.find('lockout') if pe is not None else None,'lockout-time',0,60)) if ref else global_fields
                interpretation='provider-managed authentication; native profile lockout fields do not establish SAML lockout' if key=='saml-idp' else 'resolve assigned authentication reference' if ref and pe is None else 'zero-time interpretation requires the exact release/method context' if fields['lockout_time']['parsed']==0 else 'captured configuration only; precedence and enforcement require separate evidence'
                paths.append(dict(account=account,assigned_reference=ref or None,sequence=ref if ref in seqs else None,profile=name or None,scope=loc.strip() or 'vsys' if ref else 'management',method=method,certificate_only_web=cert_only,ssh_password_fallback='not established by web setting',api_key_enforcement='not assessed',settings=fields,interpretation=interpretation))
        unresolved=any(x['method']=='reference not resolved' or any(v['state'] in ('invalid','empty') for v in x['settings'].values()) for x in paths)
        self.add('MGT-ADMIN-LOCKOUT',A,'Captured administrator authentication paths and lockout settings','medium','untested' if unresolved or not paths else 'review',
                 f'{len(paths)} account/global authentication paths recorded. Per-path settings are listed; configuration does not establish all-account lockout enforcement.',
                 'Review every applicable account, sequence and login surface against the approved policy; verify provider policy separately. Resolve zero-time semantics for the exact release and authentication method before changing settings.')
        self.results[-1]['authentication_assessment']=dict(global_management_settings=global_fields,paths=paths,enforcement='not assessed',zero_time_semantics='release/method evidence required')

    def logging(self):
        A = 'Logging and visibility'
        reach = log_destinations(self.root)
        srv = reach['servers']
        cloud_ok, state = reach['cloud'], ''
        if reach['cloud'] and self.collectors is not None:   # the source holds the connection state (live API / tech support file)
            act = [c for c in self.collectors if c.get('active')]
            cloud_ok = bool(act)
            state = (' - connected: ' + ', '.join(f"{c.get('name') or c.get('ip')} at {c.get('ip')} ({c.get('status')})" for c in act)) if act \
                else ' - but no log collector connection is active'
        elif reach['cloud']:
            state = ' - connection state not in this source'
        ext = ([f"{len(srv['syslog'])} syslog server profile(s): {', '.join(srv['syslog'][:6])}"] if srv.get('syslog') else []) \
            + ([f"HTTP server profile(s): {', '.join(srv['http'][:6])}"] if srv.get('http') else []) + (['Panorama'] if reach['panorama'] else []) \
            + ([f"Strata Logging Service (cloud logging on{state})"] if reach['cloud'] else [])
        working = bool(srv.get('syslog') or srv.get('http') or reach['panorama'] or cloud_ok)
        # 18 Oct 2026: a firewall with cloud logging on and its collector active was FAILED - the Strata Logging Service is an external collector
        self.add('LOG-SYSLOG', A, 'External log-forwarding destinations', 'high',
                 'review' if working else 'partial' if reach['cloud'] else 'fail', ('; '.join(ext) or 'no syslog / HTTP server profile, no Panorama, cloud logging off')
                 # 1.8.1: enhanced application logs go to the cloud by themselves - say so apart (test 'Enhanced application logging')
                 + ('; regular cloud forwarding is disabled; enhanced application logging is enabled, with transmission and collector receipt unverified (see "Enhanced application logging")'
                    if reach['enhanced_app_logging'] and not reach['cloud'] else ''),
                 'Forward traffic, threat, URL, WildFire, system, config and GlobalProtect logs to a collector.')
        self.advise(['Confirm the intended destination (Strata Logging Service, Panorama or a site collector). Review recorded cloud errors, DNS, TLS and service routes before changing forwarding; a licence grant does not establish collector receipt.',
                     'Repair or configure the chosen destination and its log-type match lists, then verify actual receipt at that collector. Create syslog configuration only if syslog is the intended path.'])
        sh = reach['shared']
        fwd = {t: v for t, v in sh.items() if v}
        dead = sorted(t for t, v in sh.items() if not v)
        label = {'system': 'system', 'config': 'configuration', 'globalprotect': 'GlobalProtect', 'userid': 'User-ID', 'hipmatch': 'HIP match',
                 'iptag': 'IP-tag', 'correlation': 'correlation'}
        self.add('LOG-SYSTEM-CONFIG', A, 'Configured forwarding for system and configuration logs', 'medium',
                 'pass' if {'system', 'config'} <= set(fwd) else 'partial' if fwd else 'fail',
                 (('configured forwarding: ' + '; '.join(f"{label.get(t, t)} to {', '.join(v)}" for t, v in sorted(fwd.items()))) if fwd else 'configured forwarding: none')
                 + (f"; match lists that reach no destination: {', '.join(label.get(t, t) for t in dead)} ({reach['why']})" if dead else ''),
                 'Add match lists for system, config, GlobalProtect and User-ID logs under Device > Log Settings.')
        self.advise(([f"Device > Log Settings > {', '.join(label.get(t, t).capitalize() for t in dead)}: the match lists send to Panorama / cloud logging, but "
                      f"{reach['why']} - turn on cloud logging or add a syslog server profile to them"] if dead else [])
                    + ([f"Device > Log Settings: add match lists for {', '.join(x for x in ('system', 'configuration') if {'system': 'system', 'configuration': 'config'}[x] not in fwd)} "
                        'logs that send to your collector'] if not {'system', 'config'} <= set(fwd) else []))
        uid = [n for n, z in self.zones.items() if z.findtext('enable-user-identification') == 'yes']
        self.add('LOG-USER-ID', A, 'User-ID enablement on zones', 'medium',
                 'pass' if uid else 'review' if self.zones else 'info',
                 (f"User-ID enabled on: {', '.join(uid)}" if uid else
                  'User-ID not enabled on any assessed zone; whether identity-based policy/logging is required needs owner review')
                 if self.zones else 'no zones recorded in this configuration',
                 'Confirm whether identity-based policy/logging is required. If required, enable User-ID on the chosen user zones and verify mappings and log user fields.')
        users = [z for z in self.zones if z not in self.internet and z not in uid]
        self.advise(['Confirm the identity-policy/logging requirement with the owner before changing zones.',
                     f"If required, choose the intended user zones (candidates: {', '.join(users) or 'none identified'}) and configure an appropriate User-ID source; zone enablement alone does not establish mappings."],
                    verify=['Verify current IP-to-user mappings and the user field in representative traffic logs.'])


    def published_services(self):
        """Published-service references and potential overlaps, with effective matching unverified."""
        A = 'Security policy'
        pubs = published(self.root, self.internet)
        use = self.inbound_usage or {}
        rules_use = use.get('rules', {})

        def log_note(rule):
            u = rules_use.get(rule)
            if not u:
                return ''
            cc = ', '.join(f"{k} {v}" for k, v in sorted(u.get('countries', {}).items(), key=lambda kv: -kv[1])[:4])
            return f" [log: {u['sessions']:,} session(s) from {u['sources']:,} source(s){' - ' + cc if cc else ''}, {u['completed']:,} completed]"
        candidates = []
        for pub in pubs:
            for rule in pub['rules']:
                apps = rule['apps']
                kind = ('administrative/data reference' if rule['risky'] or rule['never'] else
                        'remote-access reference' if rule['remote'] else
                        'web/mail application references' if apps and set(apps) <= {'ssl', 'web-browsing', 'smtp', 'imap', 'pop3'} else
                        'unclassified application references')
                candidates.append(dict(nat=pub['nat'], public=pub['public'], internal=pub['internal'], rule=rule['rule'],
                                       applications=apps, application_references=rule['application_references'],
                                       services=rule['services'], sources=rule['who'], classification=kind,
                                       risky_references=rule['risky'] or rule['never']))
        limits = ('Enabled allow-rule references are configuration candidates, not effective exposure. Static application groups are expanded; '
                  'filters/unknown applications are not classified as web/mail. Earlier denies, service/schedule/user/HIP/URL constraints, '
                  'NAT/routing and rules with destination ANY are not fully resolved. Port labels are heuristics; actual use and reachability remain unverified.')
        self.add('POL-PUBLISHED', A, 'Published-service configuration candidates and inspection limits', 'high',
                 'review' if pubs else 'info',
                 (f"{len(pubs)} destination-NAT reference(s); " + '; '.join(x['rule'] + ': ' + x['classification'] + ' ['
                   + ', '.join(x['risky_references'] or x['applications']) + ']; source ' + x['sources'] + log_note(x['rule']) for x in candidates)
                  if pubs else 'no enabled inbound destination-NAT reference observed') + '. ' + limits,
                 'Review the named NAT/security references, business purpose, current policy-match results and traffic logs before deciding whether access needs narrowing. No effective exposure or safe public-service classification is established by this scan.')
        self.results[-1].update(published_candidates=candidates, assessment_limits=limits, effective_policy='unverified')
        self.advise(['Review full policy/NAT matching, earlier denies, source restrictions and current traffic for the candidate services. Confirm unintended reachability before proposing an access change.'])
        over = {}   # broad rule -> {server: [(narrow rule, who, common apps)]}
        for p in pubs:
            wide = [r for r in p['rules'] if r['breadth'] == 3]
            srv = ', '.join(p['public']) or p['internal']
            for nr in (r for r in p['rules'] if r['breadth'] < 3):
                for w in wide:
                    common = sorted(set(w['apps']) & set(nr['apps'])) or (sorted(nr['apps']) if 'any' in w['apps'] else [])
                    if common:
                        over.setdefault(w['rule'], {}).setdefault(srv, []).append((nr['rule'], nr['who'], common))
        def one(w, srvs):
            apps = sorted({a for v in srvs.values() for _, _, c in v for a in c})
            by = {}
            for srv, v in srvs.items():
                for n, who, _ in v:
                    by.setdefault(n, (who, []))[1].append(srv)
            return (f"potential overlap: {w} (any source), application references {', '.join(apps)}, {len(srvs)} published server(s); narrower references: "
                    + '; '.join(f"{n} [{who}] for {', '.join(sv[:6])}" for n, (who, sv) in sorted(by.items())))
        limits = ('Candidate comparison matches published-server addresses and application references only. Services, schedules, users, HIP, '
                  'URL conditions, rule order and intervening denies are not resolved; effective bypass is unverified.')
        self.add('POL-BROAD-OVERRIDE', A, 'Potential overlap of broad and narrower published-server rules', 'high',
                 'info' if not pubs else 'review' if over else 'pass',
                 ('; '.join(one(w, v) for w, v in over.items()) or ('no published servers' if not pubs else 'no candidate overlap in this limited comparison')) + '. ' + limits,
                 'Review full policy matching and traffic for the named rules, including earlier denies and business requirements. Narrow or remove a rule only if an unintended effective overlap is confirmed.')
        self.results[-1].update(assessment_limits=limits, effective_policy='unverified')
        self.advise([f"Verify the complete match conditions, policy order and traffic logs for {w} and the narrower rules before deciding whether sources or other conditions need changing."
                     for w in over])
        # POL-SMTP-SOURCE (1.9.1, firewall-fix lesson): inbound mail from any address - when the mail comes through a provider (Exchange Online,
        # Google), only its published ranges need to reach the server; REVIEW - a server that receives straight from the internet is legitimate
        mail = [(p, r) for p in pubs for r in p['rules'] if r['mail'] and r['breadth'] == 3]
        self.add('POL-SMTP-SOURCE', A, 'Inbound mail (SMTP) limited to the mail provider when there is one', 'medium',
                 'review' if mail else 'pass' if pubs else 'info',
                 '; '.join(f"rule {r['rule']} lets {', '.join(p['public']) or p['internal']} receive SMTP from any address" for p, r in mail)
                 + (' - if mail comes through a provider, only its ranges need to reach the server' if mail else '')
                 or ('no inbound SMTP from any address' if pubs else 'no published servers'),
                 'Limit the source of inbound SMTP to the mail provider (an external dynamic list of its ranges) when the mail is delivered through one.')
        self.advise([f"Policies > Security > {r['rule']}: if Exchange Online delivers your mail, set Source to an external dynamic list of its ranges "
                     "(Objects > External Dynamic Lists, type IP List, source https://saasedl.paloaltonetworks.com/feeds/m365/worldwide/exchange/all/ipv4 - "
                     "Palo Alto's EDL Hosting Service); for Google Workspace use Google's published mail ranges; check the traffic log first for other senders"
                     for p, r in mail])
        # Limited NAT/reference candidates; effective matching, routing and owner purpose stay unverified.
        idle = [p['nat'] for p in pubs if not p['rules']]
        seen, dupes = {}, []   # public value -> earlier NATs; a later one never matches only when an earlier one covers its zones, sources and service
        cov = lambda a, b: 'any' in a or set(b) <= set(a)
        for p in pubs:
            for v in p['public_values']:
                first = next((e for e in seen.get(v, []) if cov(e['nat_from'], p['nat_from']) and cov(e['nat_source'] or ['any'], p['nat_source'] or ['any'])
                              and e['service'] in ('any', p['service'])), None)
                if first:
                    dupes.append(f"{p['nat']} (public {v}, after {first['nat']})")
                seen.setdefault(v, []).append(p)
        wrong_ = [p for p in pubs if p['zone'] and p['rules'] and all('any' not in r['to'] and p['zone'] not in r['to'] for r in p['rules'])]
        wrong = [f"{p['nat']}: {p['internal']} sits behind zone {p['zone']}, the allow rule(s) {', '.join(r['rule'] for r in p['rules'])} go to "
                 f"{', '.join(sorted({z for r in p['rules'] for z in r['to']}))}; based on configured connected/static routes, effective routing and reachability unverified" for p in wrong_]
        snat = [n for n in self.vs.findall('rulebase/nat/rules/entry') if n.findtext('disabled') != 'yes' and n.find('source-translation') is not None
                and n.find('destination-translation') is None]
        zif = {z.get('name'): set(m(z, 'network/layer3')) for z in self.vs.findall('zone/entry')}

        def egress_covers(a, b):   # a's egress interface covers b's when it is the same, a is 'any', or b's zones have only that interface
            ia, ib = (a.findtext('to-interface') or 'any').strip(), (b.findtext('to-interface') or 'any').strip()
            return ia in ('any', ib) or (ib == 'any' and set().union(*[zif.get(z, {'?'}) for z in m(b, 'to')]) == {ia})
        shadowed = []
        for i, b in enumerate(snat):
            for a in snat[:i]:
                if all('any' in (m(a, f) or ['any']) or set(m(b, f)) <= set(m(a, f)) for f in ('from', 'to', 'source', 'destination')) \
                        and (a.findtext('service') or 'any') in ('any', b.findtext('service') or 'any') and egress_covers(a, b):
                    shadowed.append(f"{b.get('name')} (below {a.get('name')})")
                    break
        nats = self.vs.findall('rulebase/nat/rules/entry')
        self.add('NET-NAT-HYGIENE', 'Zones and network protection', 'NAT, routing and policy-match candidates', 'medium',
                 'info' if not nats else 'review' if dupes or wrong or shadowed or idle else 'pass',
                 ('; '.join(([f"captured route/zone discrepancy candidates: {'; '.join(wrong)}"] if wrong else [])
                            + ([f"candidate duplicate destination NAT under the assessed match fields (effective match unverified): {', '.join(dupes)}"] if dupes else [])
                            + ([f"candidate source NAT shadowing in configured rule order (actual use and translated source unverified): {', '.join(shadowed)}"] if shadowed else [])
                            + ([f"no explicit address-based allow-rule match found for destination NAT: {', '.join(idle)}; rules to ANY are excluded by this scan, so reachability and use remain unverified"] if idle else [])))
                 or ('no candidate discrepancy found by the limited NAT/reference scan; effective routing, reachability and use unverified' if nats else 'no NAT rules'),
                 'Review complete route selection, NAT/security matching, order, traffic/hit evidence and owner purpose before deciding whether any rule should change.')
        self.results[-1]['nat_assessment'] = dict(duplicate_candidates=dupes, route_candidates=wrong, source_nat_candidates=shadowed, no_explicit_allow_reference=idle, effective_policy='unverified', reachability='unverified')
        self.advise(['Review the named NAT/security candidates, current route/PBF selection, full match conditions, order and traffic/hit evidence. A limited reference scan does not establish a dead rule, wrong effective zone or safe deletion.',
                     'Confirm intended translation, source restrictions and business/standby use with the owner. If a change is then justified, validate policy/NAT matches and affected flows, preserve rollback and use the approved change window.'])

    def hygiene(self):
        """Limited shadowing and object-reference scans; intent and effective policy are unverified."""
        A = 'Security policy'
        all_fields = ('from', 'to', 'source', 'destination', 'source-user', 'category', 'application', 'source-hip', 'destination-hip', 'service')

        def rule_key(rule):
            rt = rule.findtext('rule-type') or 'universal'
            sched = rule.find('schedule') is not None
            neg = rule.findtext('negate-source') == 'yes' or rule.findtext('negate-destination') == 'yes'
            fsets = tuple(None if (not vals or 'any' in vals) else frozenset(vals) for vals in (m(rule, f) for f in all_fields))
            return (rule.get('name'), rt, sched, neg, fsets)

        def covers(e, r):
            if e[1] != 'universal' and e[1] != r[1]:
                return False
            for a, b in zip(e[4], r[4]):
                if a is not None and (b is None or not b <= a):
                    return False
            return True

        shadow, prev = [], []
        for i, r in enumerate(self.rules, 1):
            if r.findtext('disabled') == 'yes':
                continue
            rk = rule_key(r)
            if not rk[3]:
                e = next((x for x in prev if covers(x, rk)), None)
                if e is not None:
                    shadow.append((rk[0], i, e[0]))
            if not rk[2] and not rk[3]:
                prev.append(rk)
        self.add('POL-SHADOWED', A, 'Limited rule-shadowing candidate scan', 'medium', 'review' if shadow else 'pass',
                 '; '.join(f"rule {n} (#{i}) has an earlier covering candidate {e}" for n, i, e in shadow) or 'no shadowing candidate found by this limited name/any scan; address values, dynamic groups, application defaults and complete effective matching are not resolved',
                 'Review full match conditions, object values, order and traffic evidence before concluding that a rule cannot match or selecting a change.')
        self.advise([f"Review {n} and earlier candidate {e}: verify full matching, current hit/traffic evidence and intended behaviour before deciding whether either rule should change." for n, i, e in shadow])
        uses = {}
        for x in self.root.iter():
            v = (x.text or '').strip()
            if v and len(v) < 200:
                uses[v] = uses.get(v, 0) + 1
        kinds = ('address', 'address-group', 'service', 'service-group', 'application-group', 'application-filter', 'external-list')
        unused = {k: sorted(e.get('name') for e in objects_of(self.root, k) if e.get('name') and not uses.get(e.get('name'))) for k in kinds}
        dup = {}
        for e in objects_of(self.root, 'address'):
            v = (e.findtext('ip-netmask') or e.findtext('ip-range') or e.findtext('fqdn') or '').strip()
            if v:
                dup.setdefault(v[:-3] if v.endswith('/32') else v, []).append(e.get('name'))
        dups = {v: ns for v, ns in dup.items() if len(ns) > 1}
        n = sum(len(v) for v in unused.values())
        edl = unused['external-list']
        self.add('OBJ-UNUSED', A, 'Object references and housekeeping requirements', 'low',
                 'review' if edl or n > 20 else 'info' if n or dups else 'pass',
                 (f"external dynamic list(s) with no literal reference observed: {', '.join(edl)}; " if edl else '')
                 + (f"{n} object(s) without observed literal references: " + '; '.join(f"{k} {len(v)} ({', '.join(v[:6])}{' ...' if len(v) > 6 else ''})" for k, v in unused.items() if v and k != 'external-list') if n - len(edl) > 0 else '')
                 + (f"; {len(dups)} address value(s) under several names: " + '; '.join(f"{v} = {', '.join(ns)}" for v, ns in list(dups.items())[:6]) if dups else '')
                 or 'no unreferenced names or duplicate address values observed by the literal-reference scan',
                 'Review ownership, indirect/dynamic references, intended use and rollback needs before deciding whether any object should change.')
        limits = 'Object counts use explicit name references in the configuration.'
        self.results[-1]['object_reference_observations'] = dict(literal_unreferenced=unused, limits=limits, intended_use='unverified')
        self.results[-1]['evidence'] += '; ' + limits
        self.advise(([f"Review {x}: confirm list type, fetched contents, ownership and intended use. If bidirectional IP blocking is required, assess separate source-list and destination-list rules with complete matching/order review; placing the list in both fields of one rule requires both conditions. URL/domain lists use their appropriate policy/profile mechanism. Retain deliberate spare and rollback objects." for x in edl])
                    + (["Review the named object definitions, dynamic/indirect references and ownership before considering housekeeping. No default enforcement or deletion is selected."] if n - len(edl) else []))

    def encrypted_bypass(self):
        """Bounded configuration scan, not an effective-policy or traffic-path interpreter."""
        groups = app_groups(self.root)
        filters = {e.get('name') for e in self.root.iterfind('.//application-filter/entry')}
        def unresolved(names, path=()):
            reasons = set()
            for name in names:
                if name == 'any':
                    reasons.add('application any')
                elif name in filters:
                    reasons.add('dynamic application filter ' + name)
                elif name in groups:
                    if name in path or not groups[name]:
                        reasons.add('unresolved application group ' + name)
                    else:
                        reasons |= unresolved(groups[name], path + (name,))
            return reasons
        out = [e for e in self.allow if e.get('name') not in self.own
               and (set(m(e, 'to')) & self.internet or 'any' in m(e, 'to'))
               and (not set(m(e, 'from')) & self.internet or 'any' in m(e, 'from'))]
        limits = ('Configuration candidates only. Dynamic filters/group resolution, services, schedules, users, HIP, URL conditions, '
                  'rule order and earlier denies are not fully evaluated; effective allowance and inspection are unverified.')
        broad = []
        for e in out:
            names = m(e, 'application')
            reasons = unresolved(names)
            if not names:
                reasons.add('application list not captured')
            if reasons:
                broad.append((e, sorted(reasons)))
        def scan(cid, area, title, targets, url_check=False):
            candidates = []
            for e in out:
                apps = sorted(rule_apps(e, groups) & targets)
                if not apps:
                    continue
                if url_check and any('encrypted-dns' in m(self.profiles.get('url-filtering', {}).get(p), 'block')
                                     for p in self.rule_profiles(e, 'url-filtering')):
                    continue
                candidates.append(dict(rule=e.get('name'), applications=apps,
                                       groups=sorted({via_group(e, a, groups) for a in apps} - {''})))
            uncertain = [dict(rule=e.get('name'), reasons=why) for e, why in broad]
            st = 'untested' if not self.internet else 'partial' if candidates else 'review' if uncertain else 'pass'
            observed = '; '.join(x['rule'] + ' references ' + ', '.join(x['applications'])
                                 + (' (application group ' + ', '.join(x['groups']) + ')' if x['groups'] else '') for x in candidates)
            broad_text = '; '.join(x['rule'] + ': ' + ', '.join(x['reasons']) for x in uncertain)
            text = ('no internet-facing zone recognised - not judged' if not self.internet else
                    (observed or 'no explicit candidate reference observed') + ('; broad or unresolved candidates: ' + broad_text if broad_text else ''))
            self.add(cid, area, title, 'medium', st, text + '. ' + limits,
                     'Review full policy matching and current traffic for the candidate rules. Confirm application identification, approved resolvers and inspection requirements before changing applications, groups or URL controls.')
            self.results[-1].update(candidate_rules=candidates, unresolved_candidates=uncertain,
                                    assessment_limits=limits, effective_policy='unverified')
            if candidates or uncertain:
                self.advise(['Review policy order, complete match conditions and current traffic for: '
                             + ', '.join(sorted({x['rule'] for x in candidates + uncertain}))
                             + '. Confirm intended use and inspection before any change.'])
        scan('POL-UNKNOWN-APPS', 'Security policy', 'Unknown applications: explicit and broad internet-rule candidates', {'unknown-udp', 'unknown-tcp'})
        scan('PRF-DNS-DOH', 'Security profiles', 'DNS over HTTPS: explicit and broad internet-rule candidates', {'dns-over-https'}, True)

    def run(self):
        for f in (self.management, self.admin_auth, self.policy, self.published_services, self.hygiene, self.profiles_checks, self.decryption, self.encrypted_bypass,
                  self.network, self.remote_access, self.logging):
            f()
        return self.results


def score(results):
    tot = got = 0.0
    for r in results:
        if r['status'] in ('pass', 'partial', 'fail'):
            w = WEIGHT[r['severity']]
            tot += w
            got += w if r['status'] == 'pass' else w / 2 if r['status'] == 'partial' else 0
    return round(100 * got / tot) if tot else None
