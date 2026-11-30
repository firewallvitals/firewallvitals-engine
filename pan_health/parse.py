"""Parsers for PAN-OS show-command output. Several commands return plain text inside <member>; those are parsed with patterns that
tolerate extra or missing fields (new PAN-OS releases add lines), so a parser never fails a whole run."""
import datetime as dt
import re


def flat(el):
    return {c.tag: (c.text or '').strip() for c in el} if el is not None else {}


def text(el):
    return ' '.join(t.strip() for t in el.itertext() if t and t.strip()) if el is not None else ''


def _g(rx, s, default=''):
    m = re.search(rx, s, re.S)
    return m.group(1).strip() if m else default


def _n(rx, s):
    m = re.search(rx, s)
    return int(m.group(1)) if m else 0


PAN_TIME = re.compile(r'(\d{4})[/-](\d\d)[/-](\d\d)[ T](\d\d):(\d\d):(\d\d)')


def pan_time(s):
    m = PAN_TIME.search(s or '')
    try:
        return dt.datetime(*map(int, m.groups())) if m else None
    except ValueError:
        return None


def fw_now(system, required=True):
    """The firewall's own clock ('Sat Oct 17 09:56:52 2026'), so ages never depend on the clock or time zone of the checking host."""
    try:
        return dt.datetime.strptime(' '.join((system.get('time') or '').split()), '%a %b %d %H:%M:%S %Y')
    except (ValueError, TypeError):
        if required:
            from .engine import NotAvailable
            raise NotAvailable('readable captured firewall clock')
        return None


def uptime_s(s):
    m = re.search(r'(\d+)\s+days?,\s+(\d+):(\d+):(\d+)', s or '')
    if not m:
        return None
    d, h, mi, se = map(int, m.groups())
    return d * 86400 + h * 3600 + mi * 60 + se


def system_info(result):
    return flat(result.find('system')) if result is not None else {}


def ha_state(result):
    """show high-availability state -> {'enabled': 'yes'|'no', 'state': 'active'|'passive'|...}."""
    if result is None:
        return {}
    return {'enabled': (result.findtext('.//enabled') or '').strip(), 'state': (result.findtext('.//local-info/state') or '').strip(),
            'peer_state': (result.findtext('.//peer-info/state') or '').strip(), 'mode': (result.findtext('.//local-info/mode') or '').strip()}


def ctd_clients(result):
    """show ctd-agent status security-client -> one dict per cloud security client (WifUpload, ADNS, AdnsTelemetry, ...)."""
    out = []
    for p in re.split(r'Security Client\s+', text(result))[1:]:
        m = re.match(r'([A-Za-z0-9_.-]+)\s*\((\d+)\)', p)
        out.append(dict(name=m.group(1) if m else p.split()[0], server=_g(r'Current cloud server:\s*(\S+)', p),
                        connection=_g(r'Cloud connection:\s*(\S+)', p), state=_g(r'State\s+(\w+\s*\(\d+\))', p),
                        last_error=_g(r'last err\s+(.+?)\s+Pool state', p), pool_state=_g(r'Pool state:\s*(\w+(?:\s*\(\d+\))?)', p),
                        last_update=_g(r'last update:\s*(\S+ \S+)', p), last_retry=_g(r'last connection retry:\s*(\S+ \S+)', p),
                        last_pool_close=_g(r'last pool close:\s*(\S+ \S+)', p), cert_valid=_g(r'Cert valid:\s*(\w+)', p),
                        key_valid=_g(r'Key valid:\s*(\w+)', p), proxy=_g(r'isProxy:\s*(\w+)', p)))
    if not out and not re.search(r'\bno (?:ctd-agent )?security clients?\b', text(result), re.I):
        from .engine import NotAvailable
        raise NotAvailable('recognised security-client output')
    return out


def _optional_counter(pattern, blob):
    """A missing or malformed counter is not an observed zero."""
    value = _g(pattern.replace(r'(\d+)', r'(\S+)'), blob)
    return int(value) if re.fullmatch(r'\d+', value or '') else None


def wildfire_status(result):
    blob = text(result)
    pub = blob.split('WildFire Public Cloud:', 1)[1].split('WildFire Private Cloud:', 1)[0] if 'WildFire Public Cloud:' in blob else blob
    fwd = blob.split('Forwarding info:', 1)[1] if 'Forwarding info:' in blob else ''
    fwd_pub = fwd.split('Private Cloud:', 1)[0]
    return dict(server=_g(r'Server address:[ \t]*(\S+)', pub), best=_g(r'Best server:[ \t]*(\S+)', pub),   # [ \t]: an empty field must not take the next line
                registered=_g(r'Device registered:\s*(\w+)', pub), licence=_g(r'Valid wildfire license:\s*(\w+)', pub),
                status=_g(r'Global status:\s*(.+?)\s+Connection:', pub), connection=_g(r'\sConnection:\s*(\w+)', pub),
                service_route=_g(r'Service route IP address:\s*(\S+)', pub), proxy=_g(r'Through a proxy:\s*(\w+)', pub),
                files_forwarded=_optional_counter(r'total file fwded\s*:\s*(\d+)', fwd_pub), files_failed=_optional_counter(r'total file failed\s*:\s*(\d+)', fwd_pub),
                session_upload_failed=_optional_counter(r'total session info upload failed\s*:\s*(\d+)', fwd_pub),
                queries_failed=_optional_counter(r'total cloud queries failed\s*:\s*(\d+)', fwd_pub),
                queries_timed_out=_optional_counter(r'total cloud queries timed out\s*:\s*(\d+)', fwd_pub),
                uploads_timed_out=_optional_counter(r'total cloud uploads timed out\s*:\s*(\d+)', fwd_pub))


TS = r'(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d|Not Available)'


def logging_status(result):
    """show logging-status -> log collectors (Strata Logging Service / Panorama / log collectors) with per-log-type forwarding."""
    blob = text(result)
    out = []
    rx = (r'Log Collector\s*:\s*(\S*)\s+Connection IP\s*:\s*(.+?)\s+Conn Source IP\s*:\s*(.+?)\s+High speed mode\s*:\s*(\S+)\s+'
          r'Connection Status\s*:\s*(.+?)\s+Rate\s*:\s*(\d+)\s*logs/sec(.*?)(?=Log Collector\s*:|$)')
    for m in re.finditer(rx, blob, re.S):
        types = {}
        for t in re.finditer(r'([a-z][a-z-]+)\s+' + TS + r'\s+' + TS + r'\s+(\d+)\s+(\d+)\s+(\d+)', m.group(7)):
            types[t.group(1)] = dict(created=t.group(2), forwarded=t.group(3), total=int(t.group(6)))
        clean = lambda s: re.sub(r'^lr\s*-\s*', '', s.strip())
        out.append(dict(name=m.group(1), ip=clean(m.group(2)), source=clean(m.group(3)), status=clean(m.group(5)),
                        active=clean(m.group(5)).lower() == 'active', rate=int(m.group(6)), types=types))
    if not out:
        if re.search(r'(?i)no (?:log )?collectors?(?: are)? (?:configured|connected)|no log forwarding configured',blob):
            return []
        from .engine import NotAvailable
        state='command rejected' if re.search(r'(?i)invalid (?:syntax|command)|unknown command|not authorized|permission denied|error:',blob) else 'layout not recognized' if blob.strip() else 'empty output'
        raise NotAvailable('logging-status: '+state)
    return out


def device_certificate(result):
    return flat(result.find('device-certificate')) if result is not None else {}


def url_cloud(result):
    return flat(result.find('url-cloud-status')) if result is not None else {}


def jobs(result):
    out = []
    for j in result.iterfind('.//job') if result is not None else []:
        d = flat(j)
        d['details'] = [(x.text or '').strip() for x in j.iterfind('details/line') if (x.text or '').strip()]
        out.append(d)
    return out


def licences(result):
    out = []
    for e in result.iterfind('.//entry') if result is not None else []:
        d = flat(e)
        if d.get('feature'):
            for key in ('authcode', 'auth-code'):
                d.pop(key, None)
            for key in ('base-license', 'log-storage-tb'):
                if key in d:
                    d[key.replace('-', '_')] = d.pop(key)
            for key in ('deploymenttype', 'deployment-type'):
                if key in d:
                    d['deployment_type'] = d.pop(key)
            exp = d.get('expires') or ''
            try:
                d['expires_date'] = dt.datetime.strptime(exp, '%B %d, %Y').date().isoformat()
            except ValueError:
                d['expires_date'] = ''
            out.append(d)
    return out


# ---------------------------------------------------------------- deep tests (17 Oct 2026): shared by the live API and the tech support file
SYSLOG_LINE = re.compile(r'^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) (\w+)\s+(\S+)\s+(\S*)\s+(\S+)\s+(\d+)\s+(.*)$')


def parse_syslog(text):
    out = []
    for line in (text or '').splitlines():
        m = SYSLOG_LINE.match(line)
        if m:
            ts, sev, sub, obj, ev, _, desc = m.groups()
            out.append(dict(time=ts, severity=sev, subtype=sub, object=obj, eventid=ev, description=desc.strip()))
    return out


COUNTER_LINE = re.compile(r'^([a-z][a-z0-9_]+)\s+(\d+)\s+(\d+)\s+(\w+)\s+(\w+)\s+(\w+)\s+(.*)$')


def parse_counters_text(text):
    return {m.group(1): int(m.group(2)) for m in map(COUNTER_LINE.match, (text or '').splitlines()) if m}


def parse_counters_xml(res):
    return {e.findtext('name'): int(e.findtext('value') or 0) for e in res.iterfind('.//counters/entry') if e.findtext('name')} if res is not None else {}


def parse_masterkey(src):
    """TSF text ('Master key expires at: unspecified') or live XML (expire-at 0 = not set) -> {expires, hours_left, auto_renew, on_hsm, level}."""
    if hasattr(src, 'iter'):
        exp = src.findtext('.//expire-at') or ''
        hrs = src.findtext('.//hours-to-expiry')
        return dict(expires='unspecified' if exp == '0' else exp, hours_left=int(hrs) if hrs and hrs.isdigit() and exp != '0' else None,
                    reminder=src.findtext('.//remind-at') or '', auto_renew=src.findtext('.//auto-renew-mkey') or '', on_hsm=src.findtext('.//on-hsm') or '',
                    level=src.findtext('.//encryption-level') or '')
    g = lambda rx: (re.search(rx, src or '', re.M) or [None, ''])[1].strip()
    return dict(expires=g(r'Master key expires at:\s*(.+)$'), hours_left=None, reminder=g(r'Reminders will begin at:\s*(.+)$'),
                auto_renew=g(r'Automatically renew master key lifetime:\s*(\S+)'), on_hsm=g(r'Master key on hsm:\s*(\S+)'), level=g(r'Encryption Level:\s*(\d)'))


def _text(res):
    """Live results: CDATA text or <msg> lines -> one text; TSF already gives text."""
    if res is None or isinstance(res, str):
        return res or ''
    msgs = [''.join(m.itertext()) for m in res.iter('msg')]
    return '\n'.join(msgs) if msgs else text(res)


URL_ACTIONS = ('block', 'alert', 'allow', 'continue', 'override', 'none')


def predefined_url(res):
    """Palo Alto's predefined URL-filtering profiles ('default') -> {name: {action: [categories]}}. Their contents come with the content
    updates and are NOT in the running configuration (18 Oct 2026: a firewall using 'default' was reported as 'does not block malware' -
    'default' blocks it). Live: <show><predefined><xpath>/predefined/profiles/url-filtering</xpath></predefined></show>; tech support file:
    the /predefined/profiles slice of predefined.xml (predefined_slice). Categories not listed in a profile are allowed."""
    if res is None:
        return {}
    return {e.get('name'): {a: [x.text for x in e.findall(a + '/member') if x.text] for a in URL_ACTIONS if e.find(a) is not None}
            for e in res.iterfind('.//url-filtering/entry') if e.get('name')}


def predefined_sections(f, chunk=1 << 20, cap=8 << 20, tags=('profiles', 'pan-url-categories'), scan_cap=120 << 20):
    """Retain complete bounded sections in one streaming pass, including tag attributes."""
    buffers = {tag: b'' for tag in tags}
    started, done, output = set(), set(), {tag: b'' for tag in tags}
    scanned = 0
    while scanned < scan_cap and len(done) < len(tags):
        part = f.read(min(chunk, scan_cap - scanned))
        scanned += len(part)
        for tag in tags:
            if tag in done:
                continue
            opening, closing = b'<' + tag.encode(), b'</' + tag.encode() + b'>'
            buf = buffers[tag] + part
            if tag not in started:
                match = re.search(re.escape(opening) + rb'(?=[\s>])', buf)
                if match is None:
                    buffers[tag] = buf[-(len(opening) + 1):]
                    continue
                buf = buf[match.start():]
                started.add(tag)
            end = buf.find(closing)
            if end >= 0:
                raw = buf[:end + len(closing)]
                if len(raw) <= cap:
                    output[tag] = raw
                done.add(tag)
                buffers[tag] = b''
            elif len(buf) > cap:
                done.add(tag)
                buffers[tag] = b''
            else:
                buffers[tag] = buf
        if not part:
            break
    return output


def predefined_slice(f, chunk=1 << 20, cap=8 << 20):
    """Compatibility reader for only the captured predefined profile section."""
    return predefined_sections(f, chunk, cap, tags=('profiles',))['profiles']


def predefined_url_categories(root):
    """The captured device catalogue; identifiers are never supplied by a built-in list."""
    if root is None:
        return None
    category = root if root.tag == 'pan-url-categories' else root.find('.//pan-url-categories')
    if category is None:
        return None
    entries = category.findall('entry')
    names = [e.get('name') for e in entries]
    if not names or any(not isinstance(n, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,127}', n) for n in names) or len(names) != len(set(names)):
        return None
    return dict(categories=sorted(names), complete=True, basis='captured device URL-category catalogue')


VPN_FLOW_ROW = re.compile(r'^\s*(\d+)\s+(\S+)\s+(active|inactive|init|\w+)\s+(on|off)\s+(\S+)\s+(\S+)\s+(\S+)', re.M)


def vpn_flow(src):
    """show vpn flow -> [{name, tunnel, proxy_id, state, monitor, local, peer, tunnel_if}] (1.9.5, PH-202). One row per IPsec SA pair: a tunnel
    with proxy IDs has one row per proxy ID ('<tunnel>:<proxy-id>'). state: active = an IPsec SA is installed (up); init / inactive = no
    IPsec SA now (not a verdict on its own - an on-demand tunnel is idle between uses). Live: XML <IPSec><entry>; tech support file: the
    text table. Global-protect rows (SSL VPN) are not site-to-site tunnels and are left out."""
    rows = []
    if src is not None and not isinstance(src, str):
        for e in src.iterfind('.//IPSec/entry'):
            rows.append(dict(name=e.findtext('name') or '', state=(e.findtext('state') or '').lower(), monitor=e.findtext('mon') or '',
                             local=e.findtext('localip') or '', peer=e.findtext('peerip') or '', tunnel_if=e.findtext('inner-if') or ''))
    else:
        body = (src or '').split('total IPSec tunnel shown', 1)[-1]
        for m in VPN_FLOW_ROW.finditer(body):
            rows.append(dict(name=m.group(2), state=m.group(3).lower(), monitor=m.group(4), local=m.group(5), peer=m.group(6), tunnel_if=m.group(7)))
    for r in rows:
        r['tunnel'], _, r['proxy_id'] = r['name'].partition(':')
    return rows


def wildfire_stats(src):
    """show wildfire statistics -> {uploads_initiated, uploads_succeeded, conn_fail_pub, errors{name: n}, cancelled{name: n}} (1.9.5, PH-206).
    Every counter here counts since the last restart of the WildFire process (firewall restart): a total is history, only growth between two
    readings is current (19 Oct 2026: 1,092 connection errors while WildFire worked - most were from before a fix)."""
    blob = src if isinstance(src, str) else ''.join(src.itertext()) if src is not None else ''
    block = lambda title: blob.split(title, 1)[1].split('\n\n', 1)[0] if title in blob else ''
    pairs = lambda s: {k: int(v) for k, v in re.findall(r'\b([A-Z][A-Z0-9_]{3,})\s+(\d+)\b', s)}
    errs = pairs(blob.split('Error counters:', 1)[1].split('Reset counters:', 1)[0]) if 'Error counters:' in blob else {}
    return dict(uploads_initiated=_optional_counter(r'DP Files upload initiated:\s*(\d+)', blob), uploads_succeeded=_optional_counter(r'DP Files upload succeeded:\s*(\d+)', blob),
                errors=errs, conn_fail_pub=errs.get('FWD_ERR_CONN_FAIL_PUB'), cancelled=pairs(block('Counters for file cancellation:')),
                verdicts=sum(pairs(block('Counters for verdict receiving:')).values()) if pairs(block('Counters for verdict receiving:')) else None, present=bool(blob.strip()))


# 1.9.6 (PH-111 / PH-210): decryption readiness and internet link use. Formats checked on 19 Oct 2026: live XML on a PA-5420 (11.2.16),
# tech support files of a PA-1410 (11.2.10), PA-455 (11.1) and PA-5420 (11.2).
IFACE_NAME = re.compile(r'^(?:ethernet\d+/\d+|ae\d+|tunnel|vlan|loopback)(?:\.\d+)?$')


def default_routes(src):
    """show routing route -> [{vr, nexthop, flags, interface, active}] for 0.0.0.0/0 only (PH-210: the internet link is the interface the
    default route leaves through). Live: XML <entry>; tech support file: the text table under each 'VIRTUAL ROUTER:' heading."""
    rows = []
    if src is not None and not isinstance(src, str):
        for e in src.iterfind('.//entry'):
            if (e.findtext('destination') or '').strip() == '0.0.0.0/0':
                fl = (e.findtext('flags') or '').split()
                rows.append(dict(vr=e.findtext('virtual-router') or '', nexthop=(e.findtext('nexthop') or '').strip(), flags=fl,
                                 interface=(e.findtext('interface') or '').strip(), active='A' in fl))
        return rows
    vr = ''
    for line in (src or '').splitlines():
        m = re.match(r'\s*VIRTUAL ROUTER:\s*(\S+)', line)
        if m:
            vr = m.group(1)
            continue
        m = re.match(r'0\.0\.0\.0/0\s+(\S+)\s+\d+\s+(.*)$', line)
        if m:
            toks = m.group(2).split()
            iface = next((t for t in toks if IFACE_NAME.match(t)), '')
            fl = [t for t in toks if t != iface and not t.isdigit()]
            rows.append(dict(vr=vr, nexthop=m.group(1), flags=fl, interface=iface, active='A' in fl))
    return rows


def iface_speeds(src):
    """show interface all -> {port: {'mbps': int or None, 'state': 'up' / 'down'}} for the hardware ports. Live: XML <hw><entry><speed>;
    tech support file: the 'speed/duplex/state' column ('1000/full/up'; 'ukn' = not known, port down)."""
    out = {}
    if src is not None and not isinstance(src, str):
        for e in src.iterfind('.//hw/entry'):
            sp = (e.findtext('speed') or '').strip()
            out[e.findtext('name') or ''] = dict(mbps=int(sp) if sp.isdigit() else None, state=(e.findtext('state') or '').strip())
        return out
    hw = (src or '').split('total configured logical interfaces', 1)[0]
    for m in re.finditer(r'^(\S+)\s+\d+\s+(\w+)/(\w+)/(\w+)', hw, re.M):
        out[m.group(1)] = dict(mbps=int(m.group(2)) if m.group(2).isdigit() else None, state=m.group(4))
    return out


def iface_counters(src):
    """show counter interface all -> {interface: {'rx': bytes, 'tx': bytes}}. The logical (ifnet) counters first - they exist for
    sub-interfaces too; a port's hardware counters only where no logical row exists. They count since the dataplane started (or since
    someone cleared them): a total over that time, never a rate on their own."""
    out = {}
    if src is not None and not isinstance(src, str):
        for xp in ('.//ifnet/entry', './/hw/entry'):
            for e in src.iterfind(xp):
                n, rx, tx = e.findtext('name') or '', (e.findtext('ibytes') or '').strip(), (e.findtext('obytes') or '').strip()
                if n and n not in out and rx.isdigit() and tx.isdigit():
                    out[n] = dict(rx=int(rx), tx=int(tx))
        return out
    hw, _, logical = (src or '').partition('Logical interface counters')
    for part in (logical, hw):
        for blk in part.split('Interface: ')[1:]:
            n = blk.split(None, 1)[0] if blk.strip() else ''
            rx, tx = re.search(r'bytes received\s+(\d+)', blk), re.search(r'bytes transmitted\s+(\d+)', blk)
            if n and n not in out and rx and tx:
                out[n] = dict(rx=int(rx.group(1)), tx=int(tx.group(1)))
    return out


def session_info(src):
    """show session info -> {kbps, pps, cps, max, active}. Its throughput and packet rate add up EVERY interface, traffic between internal
    zones included (a branch firewall, 19 Oct 2026: 757 Mbit/s here while the 1 Gbit/s internet port carried 116 in / 34 out) - never the internet link."""
    if src is not None and not isinstance(src, str):
        def g(tag):
            v = (src.findtext('.//' + tag) or '').strip()
            return int(v) if v.isdigit() else None
        return dict(kbps=g('kbps'), pps=g('pps'), cps=g('cps'), max=g('num-max'), active=g('num-active'))
    s = src or ''

    def t(rx):
        m = re.search(rx, s)
        return int(m.group(1)) if m else None
    return dict(kbps=t(r'Throughput:\s*(\d+)\s*kbps'), pps=t(r'Packet rate:\s*(\d+)'), cps=t(r'New connection establish rate:\s*(\d+)'),
                max=t(r'Number of sessions supported:\s*(\d+)'), active=t(r'Number of allocated sessions:\s*(\d+)'))


RM_TITLE = {'hour': 'CPU load (%) during last 24 hours:', 'day': 'CPU load (%) during last 7 days:'}


def resource_monitor(src, period):
    """show running resource-monitor -> {'dps': {dataplane: {core: {'avg': [...], 'max': [...]}}}} for one period: 'hour' = the last 24
    hours, 'day' = the last 7 days. Only cores that carry traffic: the text marks the others '*', the XML gives them all zeros (both left
    out). Live: XML data-processors/<dp>/<period>/cpu-load-average|maximum; tech support file: the text tables (eight cores per block)."""
    dps = {}
    if src is not None and not isinstance(src, str):
        for dp in src.iterfind('.//data-processors/*'):
            blk = dp.find(period)
            if blk is None:
                continue
            cores = {}
            for kind, key in (('cpu-load-average', 'avg'), ('cpu-load-maximum', 'max')):
                for e in blk.iterfind(kind + '/entry'):
                    vals = [int(v) for v in (e.findtext('value') or '').split(',') if v.strip().isdigit()]
                    cores.setdefault(e.findtext('coreid') or '?', {'avg': [], 'max': []})[key] = vals
            dps[dp.tag] = {c: v for c, v in cores.items() if any(v['avg']) or any(v['max'])}
        return {'dps': dps}
    title = RM_TITLE[period]
    parts = re.split(r'^DP (\S+):\s*$', src or '', flags=re.M)   # several dataplanes: 'DP <name>:' headings (assumed; one dataplane: none)
    for name, body in ([('dp0', parts[0])] if len(parts) == 1 else list(zip(parts[1::2], parts[2::2]))):
        if title not in body:
            continue
        cores, ids = {}, []
        for line in body.split(title, 1)[1].split('Resource utilization', 1)[0].splitlines():
            t = line.split()
            if not t or t[0] == 'avg':
                continue
            if t[0] == 'core':
                ids = t[1:]
                continue
            if ids and len(t) == 2 * len(ids):
                for i, c in enumerate(ids):
                    a, m = t[2 * i], t[2 * i + 1]
                    if a.isdigit() and m.isdigit():
                        d = cores.setdefault(c, {'avg': [], 'max': []})
                        d['avg'].append(int(a))
                        d['max'].append(int(m))
        dps[name] = {c: v for c, v in cores.items() if any(v['avg']) or any(v['max'])}
    return {'dps': dps}


def ssl_setting(src):
    """show system setting ssl-decrypt setting -> {'forward_proxy_ready': 'yes' / 'no' / '', 'inbound_proxy_ready': ...} (first vsys).
    Live: the same text inside <result><member>."""
    s = src if isinstance(src, str) else ''.join(src.itertext()) if src is not None else ''

    def g(k):
        m = re.search(k + r'\s*:\s*(\w+)', s)
        return m.group(1).lower() if m else ''
    return dict(forward_proxy_ready=g('Forward Proxy Ready'), inbound_proxy_ready=g('Inbound Proxy Ready'))
