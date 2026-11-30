from .redaction import redact_text
"""Deeper health tests (17 Oct 2026, owner: "go ahead and build the new tests"), from the tech-support-file research on real PAN-OS 11.2
files (records/product/pan-health/pan_tsf_testables_research.md, test ids TSF-*). Every test reads data a source supplies under a name:

    syslog       system log events [{time, severity, subtype, object, eventid, description}] - TSF tmp/cli/logs/show_log_system.txt;
                 live: the platform's stored system log (provided=) - classified by syslog_rules.json (data, not code)
    counters     global counters {name: value} (+ 'uptime_s')    masterkey  master key properties     sw_status  process states (text)
    mgmt_if      management port {state}      disk_space  df text      logdb_quota  quota / retention text      mlav  MLAV cloud text
    ip_user_count / arp_count  int           dns_mgmt  DNS proxy mgmt-obj text      smart  disk SMART text (TSF only)
    reboot_log   reboot cause history (TSF)  rule_hits  rule hit-count db (TSF)     platform_xml  enforced limits (TSF)
    vpn_flow     IPsec tunnel state now (show vpn flow)          ike_log  ikemgr-ng.log (TSF; debug lines name the peer's offer)
    routes       default routes (show routing route)             iface_hw  port speeds      iface_counters  bytes per interface (1.9.6)
    session_info show session info (all interfaces together)    rm_hour / rm_day  dataplane load per core   ssl_setting  Forward Proxy Ready

A source that cannot supply a name raises NotAvailable and the report shows NOT TESTED. Thresholds live in engine.DEFAULTS (site options).
"""
import bisect
import datetime as dt
import ipaddress
import json
import math
import pkgutil
import re
import xml.etree.ElementTree as ET

from . import bestpractice, parse, registry
from .engine import NotAvailable, result

_RULES = None


def rules():
    global _RULES
    if _RULES is None:
        _RULES = json.loads(pkgutil.get_data(__package__, 'syslog_rules.json'))
        _RULES['by_id'] = {r['id']: r for r in _RULES['rules']}
    return _RULES


# parsers live in parse.py (shared with the live SHOW map)
parse_syslog, parse_counters_text, parse_counters_xml, parse_masterkey, _text = (parse.parse_syslog, parse.parse_counters_text, parse.parse_counters_xml, parse.parse_masterkey, parse._text)


def _int(rx, text):
    m = re.search(rx, text or '', re.M | re.I)
    return int(m.group(1).replace(',', '')) if m else None



def _t(e):
    """Parsed time of a system-log event, parsed once and kept on the event (a big log was parsed 2.2 million times, about 10x per event)."""
    t = e.get('_t', 0)
    if t == 0:
        t = e['_t'] = parse.pan_time(e.get('time'))
    return t

def _since(syslog, days, now):
    cut = now - dt.timedelta(days=days)
    return [e for e in syslog if _t(e) and _t(e) >= cut]


def classify(syslog):
    """{rule id: [events]} using syslog_rules.json (subtype / eventid prefix / description regex)."""
    out = {}
    rs = [(r, re.compile(r['regex'], re.I) if r.get('regex') else None) for r in rules()['rules']]
    for e in syslog:
        for r, rx in rs:
            if r.get('subtype') and e['subtype'] != r['subtype']:
                continue
            if r.get('eventid') and not e['eventid'].startswith(r['eventid']):
                continue
            if rx and not rx.search(e['description']):
                continue
            out.setdefault(r['id'], []).append(e)
            break
    return out


def _span(evs):
    ts = sorted(e['time'] for e in evs)
    return (ts[0][:10], ts[-1][:10]) if ts else ('', '')


def _ctx_syslog(ctx):
    sl = ctx.get('syslog')
    if not sl:
        raise NotAvailable('syslog')
    if 'syslog_classes' not in ctx._cache:
        ctx._cache['syslog_classes'] = classify(sl)
    return sl, ctx._cache['syslog_classes']


def _now(ctx):
    return parse.fw_now(ctx.try_get('system', {}) or {})


def _last_boot(ctx, cls):
    starts = [_t(e) for e in cls.get('system_start', []) if _t(e)]
    if starts:
        return max(starts)
    up = parse.uptime_s((ctx.try_get('system', {}) or {}).get('uptime'))
    return _now(ctx) - dt.timedelta(seconds=up) if up is not None else None


def _settled(ctx, cls, evs):
    """(judged, startup): events outside / inside the start-up grace after the last restart."""
    boot = _last_boot(ctx, cls)
    if boot is None:
        return evs, []
    end = boot + dt.timedelta(minutes=ctx.options['startup_grace_min'])
    st = [e for e in evs if _t(e) and boot <= _t(e) <= end]
    ids = {id(e) for e in st}
    return [e for e in evs if id(e) not in ids], st   # by identity: comparing whole events one by one was quadratic


def _per_day(n, ctx):
    up = parse.uptime_s((ctx.try_get('system', {}) or {}).get('uptime'))
    return n / max(up / 86400, 1 / 24) if up else None


def _history(ctx, cid, area, title, rule_ids, bad_recent_h=24, warn_days=7, label='', advice=None, min_bad=1, live=None):
    """Generic system-log history test: FAILED when the event happened in the last bad_recent_h hours (>= min_bad times), WARNING within
    warn_days, OK when only older; the summary gives counts, first / last date and the share of days with the event.
    live: predicate on a result -> the live / current-state check(s) of the same service. When they are OK now and nothing has failed for
    longer than 3x the usual gap between failures (at least 30 min), the history is 'resolved - none since <time>' (1.7.3: a fixed service
    stayed FAILED for a day because the 24 h window still held the old failures)."""
    sl, cls = _ctx_syslog(ctx)
    evs = [e for r in rule_ids for e in cls.get(r, [])]
    days_total = len({e['time'][:10] for e in sl}) or 1
    if not evs:
        return result(cid, area, title, 'ok', f"none in the system log ({days_total} days held)", {'days_in_log': days_total})
    now = _now(ctx)
    judged, startup = _settled(ctx, cls, evs)
    recent = [e for e in judged if _t(e) and _t(e) >= now - dt.timedelta(hours=bad_recent_h)]
    week = _since(judged, warn_days, now)
    raw_recent = [e for e in evs if _t(e) and _t(e) >= now - dt.timedelta(hours=bad_recent_h)]
    raw_week = _since(evs, warn_days, now)
    first, last = _span(evs)
    by = {}
    for r in rule_ids:
        if cls.get(r):
            by[rules()['by_id'][r]['meaning']] = len(cls[r])
    st = 'bad' if len(recent) >= min_bad else 'warn' if week else 'ok'
    cur = [r for r in getattr(ctx, 'results', []) if live and live(r)]
    resolved, note = False, ''
    if st in ('bad', 'warn') and cur and all(r['status'] == 'ok' for r in cur):
        ts = sorted(_t(e) for e in evs if _t(e))
        day = [t for t in ts if t >= ts[-1] - dt.timedelta(hours=24)]
        pick = day if len(day) >= 3 else ts   # the usual gap: from the last day when it holds enough failures, else from the whole window
        gaps = sorted((b - a).total_seconds() for a, b in zip(pick, pick[1:]))
        need = max(1800, 3 * gaps[len(gaps) // 2]) if len(gaps) >= 2 else 86400   # one or two failures only: a full day of quiet
        quiet = (now - ts[-1]).total_seconds()
        names = ', '.join(r['check_id'] for r in cur[:3])
        if quiet >= need:
            resolved, st = True, 'ok'
            note = (f"resolved - none since {ts[-1]:%Y/%m/%d %H:%M} ({len(evs):,} earlier in the {days_total}-day window); the current check "
                    f"({names}) is OK now")
        else:
            note = (f" · the current check ({names}) is OK now - last failure {ts[-1]:%Y/%m/%d %H:%M}; it counts as resolved after "
                    f"{_dur(round(need / 60))} without failures")
    summary = (note + ' · ' if resolved else '') + (f"{len(evs):,} {label or 'events'} in {days_total} days ({first} - {last}; on {len({e['time'][:10] for e in evs})} days)"
               + f", {len(raw_week)} recorded in the last {warn_days} days; {len(week)} assessed outside the startup grace window"
               + ' · ' + '; '.join(f"{k} x{v:,}" for k, v in sorted(by.items(), key=lambda kv: -kv[1])[:4])
               + (f" · {len(startup)} excluded by startup grace policy after the last restart" if startup else '')
               + ('' if st != 'ok' or resolved else ' · recent events excluded by startup grace policy' if raw_week else ' · not recent - historic only') + ('' if resolved else note))
    return result(cid, area, title, st, summary, {'by_meaning': by, 'first': first, 'last': last, 'recent': len(recent), 'last_7_days': len(week), 'startup': len(startup), 'raw_recent': len(raw_recent), 'raw_last_7_days': len(raw_week),
                                                    'assessed_recent': len(recent), 'assessed_last_7_days': len(week), 'temporal_state': 'recent' if raw_week else 'historical',
                                                    'resolved': resolved, 'samples': [redact_text(e['description'])[:160] for e in evs[-3:]]}, '', advice if not resolved else None)


# ------------------------------------------------------------------------------------------------ tests
def evidence_window(ctx):
    """TSF-META-01: what history this input can show - every other result is read within this window."""
    s = ctx.try_get('system', {}) or {}
    up = parse.uptime_s(s.get('uptime'))
    parts, ev = [], {}
    if up is not None:
        parts.append(f"{up / 86400:.1f} days since the last restart (counters and live state cover only this)")
        ev['uptime_days'] = round(up / 86400, 2)
    sl = ctx.try_get('syslog') or []
    if sl:
        first, last = _span(sl)
        ev.update(syslog_events=len(sl), syslog_first=first, syslog_last=last)
        parts.append(f"system log {first} - {last} ({len({e['time'][:10] for e in sl})} days, {len(sl):,} events)")
    rb = ctx.try_get('reboot_log') or ''
    if rb:
        parts.append(f"reboot history {len([l for l in rb.splitlines() if 'REBOOT' in l])} entries")
    if not parts:
        raise NotAvailable('history')
    return [result('system.evidence_window', 'system', 'What history this input covers', 'info', ' · '.join(parts), ev)]


def master_key(ctx):
    mk = ctx.get('masterkey')
    o = ctx.options
    exp, hrs = str(mk.get('expires') or '').strip(), mk.get('hours_left')
    if exp.lower() in ('unspecified', '0'):
        st, txt = 'warn', 'no master key lifetime set (expires: unspecified); key-change and rotation history unverified'
    else:
        try:
            days = float(hrs) / 24 if hrs is not None and not isinstance(hrs, bool) else None
            if days is not None and not math.isfinite(days):
                days = None
        except (TypeError, ValueError, OverflowError):
            days = None
        if days is None:
            try:
                t = parse.pan_time(exp)
            except ValueError:
                t = None
            days = (t - _now(ctx)).total_seconds() / 86400 if t else None
        st = 'unknown' if days is None else 'bad' if days < o['masterkey_bad_days'] else 'warn' if days < o['masterkey_warn_days'] else 'ok'
        txt = (f"reported expiry {exp or 'unavailable'}; remaining lifetime unverified" if days is None else
               f"expires {exp or 'date unavailable'} ({days:.0f} days)")
    lvl = mk.get('level')
    txt += (f" · encryption level {lvl}" + (' (AES-256-CBC; level 2 = AES-256-GCM)' if lvl in ('0', '1') else '') if lvl else '')
    txt += f" · auto-renew {mk.get('auto_renew') or '?'} · on HSM {mk.get('on_hsm') or '?'}"
    return [result('system.master_key', 'system', 'Master key (protects every stored secret)', st, txt, mk)]


def processes(ctx):
    text = _text(ctx.get('sw_status'))
    rows = re.findall(r'(?m)^(Process|Group)\s+(\S+)\s+(\S+)', text)
    if not rows:
        raise NotAvailable('sw_status')
    down = [(t, n, s) for t, n, s in rows if s.lower() != 'running']
    procs = [r for r in rows if r[0] == 'Process']
    return [result('system.processes', 'system', 'Management-plane processes running', 'bad' if down else 'ok',
                   (f"{len(down)} not running: " + ', '.join(f"{n} ({s})" for _, n, s in down[:8])) if down else f"all {len(procs)} processes and {len(rows) - len(procs)} groups running",
                   {'not_running': [dict(type=t, name=n, state=s) for t, n, s in down]})]


def mgmt_port(ctx):
    m = ctx.get('mgmt_if')
    state = (m.get('state') or '').lower()
    if not state:
        raise NotAvailable('mgmt_if')
    if state != 'down':
        return [result('system.mgmt_port', 'system', 'Out-of-band management port', 'ok', f"management port {state}", m)]
    cfg = ctx.config()
    internet = bestpractice.internet_facing_zones(cfg, ctx.options.get('internet_zones'))
    inband = _admin_interfaces(cfg)
    inner = [i for i, z, _ in inband if z not in internet]
    # a service with no dataplane service route still leaves through the MGT port - broken while that port is unplugged (TSF-MGT-08)
    routed = {s.get('name') for s in cfg.iterfind('.//deviceconfig/system/route/service/entry')}
    need = ['dns', 'ntp', 'paloalto-networks-services'] + (['syslog'] if cfg.find('.//log-settings/syslog/entry') is not None else []) \
        + (['ldap'] if cfg.find('.//server-profile/ldap/entry') is not None else []) + (['radius'] if cfg.find('.//server-profile/radius/entry') is not None else [])
    stuck = [s for s in need if s not in routed]
    # Link state and route configuration are observations, not a connectivity simulation.
    route = cfg.find('.//deviceconfig/system/route')
    overrides = [e.get('name') for e in cfg.iterfind('.//deviceconfig/system/route/destination/entry')]
    return [result('system.mgmt_port', 'system', 'Out-of-band management port', 'review',
                   'Management port is down. Captured in-band administrator interfaces: ' + (', '.join(i for i, _, _ in inband) or 'none')
                   + '; services without an explicit per-service route: ' + (', '.join(stuck) or 'none')
                   + '. Default routes, destination overrides, address family and current connectivity require separate review; service failure is not inferred from link state.',
                   {**m, 'inband_admin_interfaces':[dict(interface=i,zone=z,services=s) for i,z,s in inband],
                    'services_without_explicit_route':stuck,'destination_overrides':overrides,
                    'internet_roles_supplied':bool(internet),'service_reachability':'not assessed'},
                   advice={'steps':['Confirm the intended management path and configured per-service/destination routes, then verify current service connectivity. Keep approved in-band designs.']})]


def _admin_interfaces(cfg):
    """[(interface, zone, services)] of interfaces whose management profile allows HTTPS / SSH / HTTP / Telnet / SNMP."""
    zone_of = {i: z.get('name') for z in cfg.iterfind('.//vsys/entry/zone/entry') for i in (x.text for x in z.iterfind('network/layer3/member'))}
    prof = {p.get('name'): [s for s in ('https', 'ssh', 'http', 'telnet', 'snmp') if (p.findtext(s) or 'no') == 'yes']
            for p in cfg.iterfind('.//network/profiles/interface-management-profile/entry')}
    out = []
    for i in cfg.iterfind('.//network/interface//entry'):
        pr = i.findtext('layer3/interface-management-profile') or i.findtext('interface-management-profile')
        if pr and prof.get(pr):
            out.append((i.get('name'), zone_of.get(i.get('name'), '?'), prof[pr]))
    return out


SMART_EMMC = re.compile(r'(TYP_A|TYP_B|PRE_EOL_INFO):\s*(0x[0-9a-fA-F]+)')


def disk_health(ctx):
    t = _text(ctx.get('smart'))
    o = ctx.options
    if SMART_EMMC.search(t):
        v = {k: int(x, 16) for k, x in SMART_EMMC.findall(t)}
        life = max(v.get('TYP_A', 0), v.get('TYP_B', 0))
        eol = v.get('PRE_EOL_INFO', 1)
        st = 'bad' if eol >= 3 or life >= 0x0A else 'warn' if eol == 2 or life >= 0x08 else 'ok'
        return [result('system.disk_health', 'system', 'System drive health (wear and errors)', st,
                       f"eMMC: wear estimate {max(0, life - 1) * 10}-{life * 10} % used (type A {v.get('TYP_A', '?')}, type B {v.get('TYP_B', '?')}) · "
                       f"pre-end-of-life {['?', 'normal', 'WARNING (80 % of reserve used)', 'URGENT (90 % of reserve used)'][min(eol, 3)]}", v)]
    used, unsafe, cycles = _int(r'Percentage Used:\s+(\d+)%', t), _int(r'Unsafe Shutdowns:\s+([\d,]+)', t), _int(r'Power Cycles:\s+([\d,]+)', t)
    crit = (re.search(r'Critical Warning:\s+(0x[0-9a-fA-F]+)', t) or [None, '0x00'])[1]
    media, hours = _int(r'Media and Data Integrity Errors:\s+([\d,]+)', t), _int(r'Power On Hours:\s+([\d,]+)', t)
    health = (re.search(r'overall-health self-assessment test result:\s*(\w+)', t) or [None, ''])[1]
    if used is None and not health:
        raise NotAvailable('smart')
    st = 'bad' if health.upper() == 'FAILED' or int(crit, 16) != 0 or (used or 0) >= 95 else 'warn' if (used or 0) >= 80 or (media or 0) > 0 else 'ok'
    # 1.9.4 (owner on a firewall that never had a power problem: "there were never power problems on this firewall"): 'Unsafe Shutdowns' vs
    # 'Power Cycles' is an UNDATED lifetime counter of the drive - factory burn-in, staging, RMA and every restart in which the OS sent the
    # drive no shutdown notice count too. It never proves power cuts on its own and never sets the status: a power cut is named only from
    # DATED evidence - the restart history (system.reboots, run before this check) with power-cycle restarts or system-log power-cut starts.
    high = unsafe is not None and cycles and unsafe / cycles >= o['unsafe_shutdown_ratio_warn']
    rb = next((r for r in ctx.results if r['check_id'] == 'system.reboots'), None)
    rev = (rb or {}).get('evidence') or {}
    dated = bool(rev.get('restarts'))
    since = (_now(ctx) - dt.timedelta(days=365)).strftime('%Y-%m-%d')
    power = [x for x in rev.get('restarts', []) if re.search(r'power', x.get('cause', ''), re.I) and (x.get('when') or '') >= since]
        # Inferred log gaps are not corroborating power evidence.
    counter = f"{unsafe} unsafe shutdowns of {cycles} power cycles over the drive's life"
    note = ('' if not high else f" · the drive's counter agrees: {counter} (dated evidence: the restart history)" if power
            else f" · drive counter: {counter} - undated (factory, staging and restarts without a shutdown notice count too); the restart history "
                 f"shows no power-cycle restart in 12 months" if dated
            else f" · drive counter: {counter} - undated, so not proof of power cuts (this input has no restart history to date them)")
    life = ''  # Report measured wear; do not extrapolate a replacement/lifetime forecast.
    return [result('system.disk_health', 'system', 'System drive health (wear and errors)', st,
                   f"SSD {health or '?'} · {used if used is not None else '?'} % worn after {f'{hours:,}' if hours else '?'} h{life} · critical warning {crit} · media errors {media or 0}"
                   + note,
                   dict(health=health, pct_used=used, unsafe_shutdowns=unsafe, power_cycles=cycles, critical_warning=crit, media_errors=media, power_on_hours=hours,
                        counter_basis='lifetime of the drive, undated', restart_history=dated, power_cycle_restarts_12m=len(power)))]


def disk_space(ctx):
    t = _text(ctx.get('disk_space'))
    rows = re.findall(r'(?m)^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)%\s+(/\S*)$', t)
    if not rows:
        raise NotAvailable('disk_space')
    o = ctx.options
    gb = lambda s: float(s[:-1]) * {'K': 1 / 1048576, 'M': 1 / 1024, 'G': 1, 'T': 1024}.get(s[-1], 1) if s[-1:].isalpha() else float(s) / 1073741824
    full = [(mnt, int(p)) for _, _, _, _, p, mnt in rows if int(p) >= o['disk_warn_pct'] and mnt not in ('/cgroup',)]
    repo = next((gb(a) for _, _, _, a, _, mnt in rows if mnt == '/opt/panrepo'), None)
    shm = next((int(p) for _, _, _, _, p, mnt in rows if mnt == '/dev/shm'), None)
    st = 'bad' if any(p >= o['disk_bad_pct'] for _, p in full) or (repo is not None and repo < 1) or (shm or 0) > 90 else \
        'warn' if full or (repo is not None and repo < o['panrepo_warn_gb']) or (shm or 0) >= 75 else 'ok'
    return [result('system.disk_space', 'system', 'Disk space (logs, upgrades, shared memory)', st,
                   (', '.join(f"{m} {p} %" for m, p in full) + ' full · ' if full else 'all partitions below ' + f"{o['disk_warn_pct']} % · ")
                   + (f"{repo:.1f} GB free for software images" if repo is not None else '') + (f" · /dev/shm {shm} %" if shm is not None else ''),
                   {'partitions': [dict(mount=m, use_pct=int(p), avail=a) for _, _, _, a, p, m in rows], 'panrepo_free_gb': repo})]


REBOOT = re.compile(r'^(?:(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) )?SYSTEM REBOOT \[(.+?)(?: at (.+?))?\]\s*$')


CLOUD_FAMILIES = {'URL cloud': ('url_cloud_conn', 'url_list_failed', 'url_election'), 'WildFire': ('wf_timeout', 'wf_resolve', 'wf_realtime'),
                  'DNS Security': ('dnssec_timeout', 'dnssec_resolve', 'dnssec_conn')}


def _onset(fam, last, first_log, o):
    """(time the failures of one service family began before `last`, chronic) - a run of failures with gaps < upstream_lead_minutes that
    ends near `last`; chronic when no quiet period of upstream_quiet_minutes precedes it, or it began more than upstream_max_lead_minutes
    before. (None, False) when that family did not fail just before the silence."""
    lead_min, quiet_min, max_lead = o.get('upstream_lead_minutes', 10), o.get('upstream_quiet_minutes', 30), o.get('upstream_max_lead_minutes', 360)
    run = [t for t in fam if t <= last + dt.timedelta(minutes=1)]
    if not run or run[-1] < last - dt.timedelta(minutes=lead_min):
        return None, False
    i = len(run) - 1
    while i > 0 and (run[i] - run[i - 1]).total_seconds() < lead_min * 60:
        i -= 1
    chronic = (i > 0 and (run[i] - run[i - 1]).total_seconds() < quiet_min * 60) or (i == 0 and run[0] - first_log < dt.timedelta(minutes=quiet_min)) \
        or (last - run[i]).total_seconds() / 60 > max_lead
    return run[i], chronic


def unplanned_starts(sl, cls, o):
    """Observed log timeline around restarts. Correlation never identifies the cause.

    The input can omit a shutdown, earlier records or an entire time window.
    Cloud failures before a gap do not establish power, UPS or upstream failure.
    """
    evs = sorted((e for e in sl if _t(e)), key=_t)
    if not evs:
        return []
    boots = sorted(_t(e) for e in cls.get('system_start', []) if _t(e))
    grace = dt.timedelta(minutes=o.get('startup_grace_min', 30))
    fams = {f: sorted(_t(e) for k in ks for e in cls.get(k, []) if _t(e) and not any(b <= _t(e) <= b + grace for b in boots))   # start-up noise out
            for f, ks in CLOUD_FAMILIES.items()}
    downs = [_t(e) for e in cls.get('system_shutdown', []) if _t(e)]
    boot_min, lead_min = o.get('boot_minutes', 10), o.get('upstream_lead_minutes', 10)
    times = [_t(e) for e in evs]
    out = []
    for w in boots:
        if any(w - dt.timedelta(hours=2) <= d <= w for d in downs):
            continue
        k = bisect.bisect_left(times, w - dt.timedelta(seconds=30))
        if k == 0:
            out.append(dict(start=f'{w:%Y/%m/%d %H:%M}', last='', silence_min=None, lost='', lead_min=None, families=[], chronic=[],
                            label='restart with no earlier log in this input; cause unverified', shutdown_recorded=False,
                            cause_verified=False, cloud_failures_precede_gap=False, evidence_basis='system-log timeline'))
            continue
        last = times[k - 1]
        silence = (w - last).total_seconds() / 60
        onsets = {f: _onset(ts, last, times[0], o) for f, ts in fams.items()}
        lost_f = {f: t for f, (t, c) in onsets.items() if t and not c and (last - t).total_seconds() / 60 >= lead_min}
        chronic = sorted(f for f, (t, c) in onsets.items() if t and c)
        lost = min(lost_f.values()) if lost_f else None
        lead = (last - lost).total_seconds() / 60 if lost else 0
        if silence > boot_min and lost:
            label = 'restart without a recorded shutdown; cloud failures preceded the log gap (cause unverified)'
        elif silence > boot_min:
            label = 'restart without a recorded shutdown; cause unverified' + (' - cloud failures were already frequent'
                                                                        if chronic and not lost_f else '')
        else:
            label = 'restart without a recorded shutdown; short log gap, cause unverified'
        out.append(dict(start=f'{w:%Y/%m/%d %H:%M}', last=f'{last:%Y/%m/%d %H:%M:%S}', silence_min=round(silence),
                        lost=f'{lost:%Y/%m/%d %H:%M}' if lost else '', lead_min=round(lead) if lost else None, families=sorted(lost_f), chronic=chronic,
                        label=label, shutdown_recorded=False, cause_verified=False,
                        cloud_failures_precede_gap=bool(lost), evidence_basis='system-log timeline'))
    return out


def _dur(m):
    return f"{m // 1440} d {m % 1440 // 60} h" if m >= 1440 else f"{m // 60} h {m % 60} min" if m >= 60 else f"{m} min"


def reboots(ctx):
    """TSF-STB-01: reboot causes (reboot.log keeps the history across upgrades on 11.2+); live: system-log start / shutdown events."""
    now, rows = _now(ctx), []
    rb = ctx.try_get('reboot_log') or ''
    for line in rb.splitlines():
        m = REBOOT.match(line.strip())
        if not m:
            continue
        stamp, cause, at = m.groups()
        when = parse.pan_time(stamp.replace('-', '/')) if stamp else None
        if when is None and at:
            for fmt in ('%a %b %d %H:%M:%S %Z %Y', '%a %b %d %H:%M:%S %Y'):
                try:
                    when = dt.datetime.strptime(re.sub(r' [A-Z]{3,4} (\d{4})$', r' \1', at), fmt.replace(' %Z', ''))
                    break
                except ValueError:
                    continue
        cause = cause.strip()
        rows.append(dict(cause='cause not recorded' if cause.lower().startswith('at ') or not cause else cause, when=f'{when:%Y-%m-%d}' if when else '', _w=when))
    if not rows:
        try:
            _, cls = _ctx_syslog(ctx)
        except NotAvailable:
            raise NotAvailable('reboot history')
        downs = {e['time'][:16] for e in cls.get('system_shutdown', [])}
        for e in cls.get('system_start', []):
            w = _t(e)
            planned = any(abs((parse.pan_time(d.replace('-', '/') + ':00') or w) - w).total_seconds() < 1800 for d in downs) if w else False
            rows.append(dict(cause='shutdown recorded before restart' if planned else 'cause unknown (no shutdown recorded)', when=e['time'][:10], _w=w))
    if not rows:
        up = parse.uptime_s((ctx.try_get('system', {}) or {}).get('uptime'))
        live = 'live' in str(getattr(ctx.source, 'kind', ''))
        return [result('system.reboots', 'system', 'Restart history (power cuts, unknown restarts)', 'info',
                       (f"last restart {up / 86400:.1f} days ago" if up else 'no restart in the system log')
                       + (' · restart causes (power cut, unknown, planned) come from a tech support file - the firewall logs its start before syslog forwarding runs'
                          if live else ' · this tech support file holds no restart-history file (PAN-OS 11.2 and later keep one across upgrades)'),
                       {'uptime_days': round(up / 86400, 1) if up else None})]
    detail, full = [], True
    try:   # the system log explains each unplanned start (1.7.3) - also when the causes come from reboot.log
        sl, cls = _ctx_syslog(ctx)
        detail = unplanned_starts(sl, cls, ctx.options)
        full = sum(1 for e in sl[:5000] if (e.get('severity') or '').lower().startswith('info')) > 50   # every severity, or medium+ only
    except NotAvailable:
        pass
    unplanned = [r for r in rows if re.search(r'power cycle|unplanned|watchdog|panic|crash|hardware', r['cause'], re.I)]
    y = [r for r in unplanned if r['_w'] and r['_w'] >= now - dt.timedelta(days=365)]
    q = [r for r in unplanned if r['_w'] and r['_w'] >= now - dt.timedelta(days=90)]
    unknown_causes = any('unknown' in r['cause'].lower() for r in rows)
    recent_faults = [r for r in q if re.search(r'watchdog|panic|crash|hardware', r['cause'], re.I)]
    st = 'bad' if recent_faults else 'review' if unplanned or unknown_causes or detail else 'ok'
    by = {}
    for r in rows:
        k = re.sub(r'\s+\d.*$', '', r['cause'])
        by[k] = by.get(k, 0) + 1
    hm = lambda t, ref: t[11:] if t[:10] == ref[:10] else t   # the time alone on the same day, else date and time
    expl = '; '.join(f"restart {d['start']}: " + (f"last log {hm(d['last'], d['start'])} (gap {_dur(d['silence_min'])})" if d['last'] else 'no earlier log')
                     + (f", {' and '.join(d['families'])} failed from {hm(d['lost'], d['start'])} - {_dur(d['lead_min'])} before the gap" if d['lost'] else '')
                     + (f" ({', '.join(d['chronic'])} failures were already frequent)" if d['chronic'] else '') + f" - {d['label']}"
                     for d in detail[-5:])
    adv = {'steps': ['Correlate restart timestamps and recorded causes with operator change records and crash/watchdog evidence. A recorded power cycle alone does not establish an unplanned outage or UPS fault.',
                     'For a recent explicit crash or hardware fault, preserve diagnostics and investigate with Palo Alto support.']} if recent_faults else None
    r = result('system.reboots', 'system', 'Restart history and recorded causes', st,
               f"{len(rows)} restarts recorded (coverage is limited to this input): " + ', '.join(f"{k} x{v}" for k, v in sorted(by.items(), key=lambda kv: -kv[1]))
               + (f" · {len(y)} recorded fault/power-cycle causes in the last 12 months ({len(q)} in the last 90 days, latest {max(r['when'] for r in y)})" if y else ' · no recorded fault/power-cycle cause in the available history')
               + (f" · from the system log: {expl}" if detail else '')
               + (' (this input holds only medium and higher system-log events - the real silence can be shorter)' if detail and not full else ''),
               {'restarts': [{k: v for k, v in r.items() if k != '_w'} for r in rows[-20:]], 'unplanned_12m': len(y), 'unplanned_90d': len(q),
                'unplanned_starts': detail[-20:], 'temporal_state': 'recent' if q else 'historical',
                'confidence': 'recorded cause; operator intent unverified', 'recent_explicit_faults': len(recent_faults)})
    if adv and st in ('bad', 'warn'):
        r['advice'] = adv
    return [r]


def retention(ctx):
    """Local retention, with captured sending evidence separate from collector receipt."""
    t = _text(ctx.get('logdb_quota'))
    days = {k: int(v) for k, v in re.findall(r'(?m)^\s*([a-z-]+): Logs and Indexes: \S*\s+Current Retention: (\d+) days', t)}
    if not days:
        raise NotAvailable('logdb_quota')
    o = ctx.options
    fwd = next((r for r in ctx.results if r['check_id'] == 'logging.cloud_forwarding'), None)
    forwarding_state = 'fault observed' if fwd and fwd['status'] == 'bad' else 'unverified'
    needed = [k for k in ('traffic', 'threat') if k in days]
    sent, observations = set(), []
    try:
        now = _now(ctx)
    except NotAvailable:
        now = None
    for collector in (fwd or {}).get('evidence', {}).get('collectors', []):
        if not collector.get('active'):
            continue
        for kind in needed:
            value = collector.get('types', {}).get(kind, {})
            try:
                stamp = parse.pan_time(value.get('forwarded'))
                total = float(value.get('total') or 0)
            except (ValueError, TypeError, OverflowError):
                continue
            age = (now - stamp).total_seconds() / 60 if stamp and now else None
            if stamp and math.isfinite(total) and total > 0:
                observations.append({'type':kind, 'collector':collector.get('name') or collector.get('ip'),
                                     'forwarded':value.get('forwarded'), 'total':total, 'age_minutes':round(age, 1) if age is not None else None})
                if age is not None and 0 <= age <= 15:
                    sent.add(kind)
    if forwarding_state != 'fault observed' and needed and all(k in sent for k in needed):
        forwarding_state = 'sending observed'
    # A failed collector path cannot rule out other paths or historical remote copies.
    off_box = True if forwarding_state == 'sending observed' else None
    core = {k: days[k] for k in ('traffic', 'threat', 'system', 'config', 'urlsum', 'globalprotect', 'userid') if k in days}
    low = min((days[k] for k in ('traffic', 'threat') if k in days), default=None)
    st = 'bad' if low is not None and low < o['retention_fail_days'] and forwarding_state == 'fault observed' else \
        'warn' if low is not None and low < o['retention_warn_days'] else 'info' if off_box is None else 'ok'
    note = ('sending observed for the assessed traffic/threat types; collector receipt and remote retention unverified' if off_box else
            'captured forwarding check reports a fault; other destinations, remote copies and collector receipt unverified' if forwarding_state == 'fault observed' else
            'off-box transmission and collector receipt unverified; a configured destination or active connection alone is not sending evidence')
    return [result('logging.retention', 'logging', 'Local log retention (days the firewall keeps)', st,
                   ', '.join(f"{k} {v} days" for k, v in core.items()) + ' · ' + note,
                   {'retention_days': days, 'forwarded_off_box': off_box, 'forwarding_state':forwarding_state,
                    'sending_observations':observations, 'collector_receipt':'unverified', 'remote_retention':'unverified'})]


def forward_failures(ctx):
    return [_history(ctx, 'logging.forward_failures', 'logging', 'Log forwarding failures (system log)', ['log_hints_exceeded', 'log_forward_fail'],
                     bad_recent_h=24, label='forwarding alarms', live=lambda r: r['check_id'] == 'logging.cloud_forwarding' or r['check_id'].startswith('logging.collector.'))]


def userid(ctx):
    """TSF-UID-01/02/04: server monitoring failures, mapping coverage, failed config fetch after boot."""
    cfg = ctx.config()
    monitors = cfg.findall('.//user-id-collector/server-monitor/entry')
    zones = [z.get('name') for z in cfg.iterfind('.//vsys/entry/zone/entry') if z.findtext('enable-user-identification') == 'yes']
    if not monitors and not zones:
        return [result('identity.userid', 'identity', 'User-ID (who is behind each IP address)', 'info', 'User-ID not configured', {'configuration':'not configured'}, advice={'steps':['Review whether identity-based policy/logging is required here. If required, choose suitable User-ID sources and verify mappings; no monitoring fault or permission change is established by this observation.']})]
    now, parts, st, ev = parse.fw_now(ctx.try_get('system', {}) or {}, required=False), [], 'ok', {'server_monitors': len(monitors), 'userid_zones': zones}
    try:
        sl, cls = _ctx_syslog(ctx)
        denied = cls.get('uid_monitor_denied', [])
        week = _since(denied, 7, now) if now is not None else []
        if denied:
            parts.append(f"server monitoring 'access denied' {len(denied):,} times on {len({e['time'][:10] for e in denied})} days ({_span(denied)[0]} - {_span(denied)[1]})")
            st = 'bad' if week else 'warn'
        try:
            boot = _last_boot(ctx, cls)
        except NotAvailable:
            boot = None
        usable_boot = boot is not None and now is not None and bool(boot.tzinfo)==bool(now.tzinfo) and boot <= now
        fetch = cls.get('uid_cfg_fetch_failed', [])
        fetch_facts = []
        for e in fetch:
            when = _t(e)
            comparable = when is not None and now is not None and bool(when.tzinfo)==bool(now.tzinfo)
            relation = ('time not recorded or invalid' if when is None else 'capture clock not recorded' if now is None else
                        'timestamp offsets cannot be compared' if not comparable else 'timestamp after capture' if when > now else
                        'restart time not recorded' if not usable_boot else
                        'after captured restart' if when >= boot else 'before captured restart')
            fetch_facts.append(dict(time=e.get('time'), relation=relation))
        after = sum(f['relation']=='after captured restart' for f in fetch_facts)
        recent = any(_t(e) is not None and now is not None and bool(_t(e).tzinfo)==bool(now.tzinfo) and dt.timedelta(0) <= now-_t(e) <= dt.timedelta(hours=24) for e in fetch)
        time_gap = any(f['relation'] in ('time not recorded or invalid','timestamp after capture','capture clock not recorded','timestamp offsets cannot be compared') for f in fetch_facts)
        if fetch:
            parts.append(f'{len(fetch)} recorded User-ID configuration-fetch failure(s); '
                         + (f'{after} after the captured restart. ' if usable_boot else 'Restart attribution is not recorded. ')
                         + 'These events do not establish a continuing failure or a requirement to commit.')
            if st == 'ok':
                st = 'review' if recent or time_gap else 'info'
        ev.update(monitor_denied=len(denied), cfg_fetch_failures=len(fetch), cfg_fetch_failed_after_boot=after,
                  cfg_fetch_events=fetch_facts, cfg_fetch_restart_time=str(boot) if usable_boot else None,
                  cfg_fetch_current_failure='not established by recorded events', cfg_fetch_commit_required='not established')
    except NotAvailable:
        pass
    maps, hosts = ctx.try_get('ip_user_count'), ctx.try_get('arp_count')
    if maps is not None:
        work = now is not None and now.weekday() in tuple(ctx.options['work_days']) and ctx.options['work_hours'][0] <= now.hour < ctx.options['work_hours'][1]
        parts.append(f"{maps:,} IP-to-user mapping(s) found; eligible user-device coverage unknown"
                     + (f". ARP lists {hosts:,} neighbours, including devices that may not require user mappings" if hosts else '')
                     + (f". Measured {now:%a %H:%M}" + ('' if work else ' outside configured working hours') if now is not None else '. Capture clock not recorded'))
        ev.update(mappings=maps, arp_hosts=hosts, coverage_pct=None, eligible_user_devices=None,
                  measured_at=f'{now:%Y-%m-%d %H:%M}' if now is not None else None, working_hours=work if now is not None else None)
        if st == 'ok':
            st = 'review'
    if not parts:
        raise NotAvailable('user-id state')
    steps = []
    if ev.get('monitor_denied'):
        steps += ['Review the recorded access-denied events and current User-ID server-monitor state; identify the affected domain controllers, account and authentication method.',
                  'If access denial persists, compare the service account with the vendor requirements and apply only the permissions needed for the confirmed monitoring method.']
    if ev.get('cfg_fetch_failures'):
        steps.append('Verify whether the recorded configuration-fetch failure persists; review current commit/status logs before deciding whether another commit is required.')
    steps.append('Review the intended user population and mapping sources. Mapping/ARP counts do not establish eligible-user coverage or a requirement to enable additional sources.')
    return [result('identity.userid', 'identity', 'User-ID (who is behind each IP address)', st, ' · '.join(parts), ev, advice={'steps':steps})]


def own_tls(ctx):
    sl, cls = _ctx_syslog(ctx)
    evs = cls.get('own_tls_intercepted', [])
    if not evs:
        return [result('cloud.own_tls', 'cloud', 'Certificate trust errors on the firewall’s cloud connections', 'ok', 'no matching certificate-trust errors in the available system log', {})]
    now = _now(ctx)
    week = _since(evs, 7, now)
    svc = {}
    for e in evs:
        k = re.split(r' Server certificate| certificate validation', e['description'])[0].strip()[:40]
        svc[k] = svc.get(k, 0) + 1
    days = sorted({e['time'][:10] for e in evs})
    return [result('cloud.own_tls', 'cloud', 'Certificate trust errors on the firewall’s cloud connections', 'warn' if week else 'info',
                   f"{len(evs):,} certificate failures 'self signed certificate in chain' on {', '.join(days[:5])}{' …' if len(days) > 5 else ''}: "
                   + ', '.join(f"{k} x{v}" for k, v in sorted(svc.items(), key=lambda kv: -kv[1])[:4])
                   + (f' · {len(week)} in the seven days before capture' if week else ' · recorded history; none in the seven days before capture')
                   + ' · the log establishes a certificate-trust failure; inspection, trust-chain configuration and other causes require investigation',
                   {'days': days, 'by_service': svc, 'last_7_days': len(week), 'temporal_state': 'recent' if week else 'historical', 'cause': 'unverified'})]


def url_history(ctx):
    return [_history(ctx, 'cloud.url_history', 'cloud', 'URL filtering cloud - failures in the system log', ['url_list_failed', 'url_cloud_conn', 'url_election'],
                     label='URL cloud failures', min_bad=ctx.options['history_min_bad'], live=lambda r: r['check_id'] == 'cloud.url')]


def wildfire_history(ctx):
    return [_history(ctx, 'cloud.wildfire_history', 'cloud', 'WildFire cloud - failures in the system log', ['wf_timeout', 'wf_resolve', 'wf_realtime'],
                     label='WildFire failures', min_bad=ctx.options['history_min_bad'], live=lambda r: r['check_id'] == 'cloud.wildfire')]


def dns_security_history(ctx):
    return [_history(ctx, 'cloud.dns_security_history', 'cloud', 'DNS Security cloud - failures in the system log', ['dnssec_timeout', 'dnssec_resolve', 'dnssec_conn'],
                     label='DNS Security failures', min_bad=ctx.options['history_min_bad'],
                     live=lambda r: r['check_id'].startswith('cloud.client.') and 'dns' in r['check_id'].lower() and 'telemetry' not in r['check_id'].lower())]


def content_activation(ctx):
    """TSF-CHG-02: content downloaded after a restart waits for a commit; a finding only while the installed content is old."""
    sl, cls = _ctx_syslog(ctx)
    boot, now = _last_boot(ctx, cls), _now(ctx)
    pend = [e for e in cls.get('content_not_activated', []) if boot is None or (_t(e) or now) >= boot]
    fail = _since(cls.get('content_download_failed', []), 7, now)
    stale = [r['title'] for r in ctx.results if r['check_id'] in ('content.threats', 'content.antivirus', 'content.wildfire') and r.get('evidence',{}).get('freshness') in ('stale','old')]
    content = [r for r in ctx.results if r['check_id'] in ('content.threats', 'content.antivirus', 'content.wildfire')]
    current_known = bool(content) and all(r.get('evidence',{}).get('freshness')=='current' for r in content)
    # Logs establish dated events. Unrelated versions/kinds or schedule warnings
    # cannot establish a present activation failure or clear a historic one.
    st = 'warn' if fail else 'unknown' if pend and not content else 'info' if pend else 'ok'
    kinds = sorted({(re.search(r'new (\w+) content', e['description']) or [None, 'content'])[1] for e in pend})
    parts = []
    if pend:
        parts.append(f"after the restart new content waited for a commit ({', '.join(kinds)})"
                     + (f"; stale-content checks: {', '.join(stale)}; cause/current activation state unverified" if stale else
                        '; captured installed-content checks pass; whether this recorded activation condition still applies requires verification' if current_known else
                        '; current installed-content/activation evidence incomplete'))
    if fail:
        parts.append(f"{len(fail)} download failures in 7 days")
    steps = []
    if fail:
        steps.append('Review the recorded download errors, successful retries, update jobs and currently installed versions. Verify current DNS/service-route and full policy/traffic evidence before attributing the failures to connectivity or policy.')
    if pend:
        steps.append('Verify current update jobs, installed versions and any current pending-activation state. A historical pending event does not establish that a commit is still required. Only if the current condition requires a commit, review candidate changes and approval before using the applicable activation workflow.')
    return [result('content.activation', 'content', 'Content download and activation evidence', st,
                   ' · '.join(parts) or 'no matching pending-activation events or download failures in the available seven-day log window',
                   {'pending_after_boot': len(pend), 'download_failures_7d': len(fail), 'stale_content': stale,
                    'activation_events': [dict(time=e.get('time'),description=e.get('description'),stage='historical pending activation') for e in pend],
                    'content_observations': [dict(kind=r['check_id'],version=r.get('evidence',{}).get('version'),freshness=r.get('evidence',{}).get('freshness')) for r in content],
                    'installed_content_checks_passed': current_known, 'current_pending_activation': 'unverified', 'cause': 'unverified'},
                   advice={'steps': steps} if steps else None)]


def ml_engines(ctx):
    t = _text(ctx.try_get('mlav') or '')
    conn = (re.search(r'Cloud connection:\s*(\w+)', t) or [None, ''])[1]
    stop = []
    try:
        _, cls = _ctx_syslog(ctx)
        stop = cls.get('mlav_stopped', [])
    except NotAvailable:
        pass
    if not conn and not stop:
        raise NotAvailable('mlav')
    now = _now(ctx)
    st = 'bad' if conn and conn.lower() != 'connected' else 'warn' if _since(stop, 7, now) else 'ok'
    return [result('cloud.ml_engines', 'cloud', 'Inline machine learning (MLAV) engines', st,
                   f"MLAV cloud {conn or '?'}" + (f" · 'all machine learning engines stopped' {len(stop)} time(s), last {_span(stop)[1]}" if stop else ''),
                   {'cloud': conn, 'stopped_events': len(stop)})]


def ntp(ctx):
    cfg = ctx.config()
    inventory=bestpractice.ntp_configuration(cfg)
    servers=[s for s in inventory if s['address']['state']=='explicit']
    noauth=[s for s in servers if s['method']=='none']
    fails = []
    try:
        _, cls = _ctx_syslog(ctx)
        fails = _settled(ctx, cls, _since(cls.get('ntp_fail', []), 1, _now(ctx)))[0]
    except NotAvailable:
        pass
    if not servers:
        return [result('system.ntp', 'system', 'Time synchronisation (NTP)', 'bad', 'no NTP servers configured - log times and certificates depend on the clock', {})]
    st = 'warn' if fails else 'info'
    return [result('system.ntp', 'system', 'NTP configuration and captured failure events', st,
                   f"{len(servers)} NTP server addresses configured; {len(noauth)} explicitly select no authentication. This file does not include current synchronisation status."
                   + (f" · {len(fails)} recorded sync failures in the last 24 h" if fails else ''),
                   {'servers':len(servers),'unauthenticated':len(noauth),'sync_failures_24h':len(fails),'configuration':inventory,'current_sync':'not in this input','authentication_success':'not assessed'})]


def auth_failures(ctx):
    sl, cls = _ctx_syslog(ctx)
    evs = cls.get('auth_fail', [])
    days = len({e['time'][:10] for e in sl}) or 1
    if not evs:
        return [result('management.auth_failures', 'management', 'Failed logins (admin, VPN, captive portal)', 'ok', f"no failed logins in {days} days", {})]
    pub, priv, prof = 0, 0, {}
    for e in evs:
        m = re.search(r'From: ([0-9a-fA-F:.]+)', e['description'])
        try:
            a = ipaddress.ip_address(m.group(1).rstrip('.')) if m else None
            if a is not None:
                pub, priv = (pub + 1, priv) if a.is_global else (pub, priv + 1)
        except ValueError:
            pass
        p = (re.search(r"auth profile '([^']*)'", e['description']) or [None, '?'])[1]
        prof[p] = prof.get(p, 0) + 1
    per_day = len(evs) / days
    o = ctx.options
    st = 'bad' if per_day >= o['auth_fail_bad_per_day'] else 'warn' if per_day >= o['auth_fail_warn_per_day'] else 'ok'
    return [result('management.auth_failures', 'management', 'Failed logins (admin, VPN, captive portal)', st,
                   f"{len(evs):,} failed logins in {days} days ({per_day:.0f} per day) · from public addresses {pub:,}, internal {priv:,} · by authentication profile: "
                   + ', '.join(f"{k} x{v:,}" for k, v in sorted(prof.items(), key=lambda kv: -kv[1])[:4])
                   + '; attack mechanism, legitimacy and current authentication enforcement unverified',
                   {'total': len(evs), 'per_day': round(per_day, 1), 'public': pub, 'internal': priv, 'by_profile': prof, 'attack_mechanism': 'unverified'},
                   advice={'steps': ['Review failed usernames, source addresses, timing, authentication profile and current login behaviour before classifying the events or blocking sources. Aggregate counts alone do not establish password spraying.',
                                     'Review the separate GlobalProtect MFA and lockout findings. Verify every login path; where a password-only path is confirmed, use supported provider-enforced SAML/RADIUS MFA or an appropriately required client certificate plus password.']})]



def api_keys(ctx):
    """management.api_keys (1.9.5, PH-204 - a hub lesson of 19 Oct 2026: PAN-OS 11.2 logged this at every commit and no test reported it): API keys
    generated with the deprecated key algorithm. PAN-OS writes 'The latest API KeyGen was executed on <date> with the deprecated algorithm ...'
    to the system log while no API key certificate is set (Device > Setup > Management > Authentication Settings). From the input only: the
    system log line and the configuration."""
    cfg = ctx.config()
    api = cfg.find('.//deviceconfig/setting/management/api')
    cert = next((x.text.strip() for x in (api.iter('certificate') if api is not None else []) if (x.text or '').strip()), '')
    sl = ctx.try_get('syslog') or []
    if not sl and not cert:
        raise NotAvailable('syslog')
    hits = [e for e in sl if 'API KeyGen' in e.get('description', '') and 'deprecated' in e.get('description', '')]
    last = max(hits, key=lambda e: _t(e) or dt.datetime.min) if hits else None
    m = re.search(r'executed on (.+?) with the deprecated', last['description']) if last else None
    when = m.group(1).strip() if m else (last['time'][:10] if last else '')
    ev = {'certificate': cert, 'deprecated_keygen_lines': len(hits), 'last_keygen': when, 'last_line_time': last['time'] if last else ''}
    if hits and not cert:
        st, summ = 'warn', (f"API keys are generated with the deprecated algorithm (the latest on {when}; the system log says so {len(hits)} time"
                            f"{'s' if len(hits) != 1 else ''}, last {last['time'][:16]}) and no API key certificate is set")
    elif hits:
        st, summ = 'info', (f"API key certificate set ({cert}), but the log still names a key generated on {when} with the deprecated algorithm - keys made "
                            'before the certificate was set keep the old algorithm until they are generated again')
    elif cert:
        st, summ = 'ok', f"API key certificate set ({cert}); no key generated with the deprecated algorithm in the log"
    else:
        st, summ = 'info', 'no API key certificate set; no key generation with the deprecated algorithm in the system log of this input'
    adv = {'steps': ['Device > Setup > Management > Authentication Settings: set the API Key Certificate (a certificate held on this firewall).',
                     'Then generate the API keys again and swap them into every integration that uses one (monitoring, backup, automation) in one '
                     'planned change - a key made before the certificate was set keeps the deprecated algorithm.'],
           'verify': ["Monitor > Logs > System: no new 'API KeyGen ... deprecated algorithm' line after the next commit"]} if st == 'warn' else None
    return [result('management.api_keys', 'management', 'API keys use the current key algorithm (API key certificate)', st, summ, ev,
                   'Set an API key certificate and generate the API keys again.' if st == 'warn' else '', adv)]

def _counter_test(ctx, cid, title, names, warn, bad, pct_of_pkts=False, note=''):
    c = ctx.get('counters')
    vals = {n: c.get(n, 0) for n in names}
    total = sum(vals.values())
    pd = _per_day(total, ctx)
    if pd is None:
        raise NotAvailable('uptime')
    share = 100 * total / c['pkt_recv'] if c.get('pkt_recv') else None
    if pct_of_pkts and share is not None:
        st = 'bad' if share > bad else 'warn' if share > warn else 'ok'
        lvl, val, unit = f"{share:.3f} % of received packets", share, lambda x: f"{x:g} %"
    else:
        st = 'bad' if pd > bad else 'warn' if pd > warn else 'ok'
        lvl, val, unit = f"estimated {pd:,.0f} per day since restart", pd, lambda x: f"{x:,.0f} a day"
    # 1.9.5 (PH-207, 19 Oct 2026: WARNING at 998,911 a day, FAILED at 1,002,745 a day overnight with nothing changed): a rate within
    # threshold_margin_pct of a line is named 'at the threshold' - it can flip from one run to the next; the input alone shows it, no history
    line = min((x for x in (warn, bad) if x), key=lambda x: abs(val - x) / x, default=None)
    margin = round(100 * (val - line) / line, 1) if line else None
    near = margin is not None and abs(margin) <= ctx.options['threshold_margin_pct'] and total > 0
    if near and st == 'bad':
        st = 'warn'
    return result(cid, 'counters', title, st, f"{total:,} since the last restart ({lvl}" + (f"; {share:.3f} % of packets" if share is not None and not pct_of_pkts else '') + ')'
                  + (f" · at the {'FAILED' if line == bad else 'WARNING'} line ({unit(line)}, {abs(margin):g} % {'over' if margin > 0 else 'under'}) - a small rate change can cross this line; this file alone does not establish a trend" if near else '')
                  + (' · ' + ', '.join(f"{n} {v:,}" for n, v in vals.items() if v) if total else '') + (f" · {note}" if note and st != 'ok' else ''),
                  {'counters': vals, 'per_day': round(pd), 'share_of_packets_pct': round(share, 4) if share is not None else None,
                   'confidence': 'counter observed; cause and user impact unverified', 'trend': 'unknown', 'temporal_state': 'since restart',
                   **({'threshold': line, 'threshold_kind': 'bad' if line == bad else 'warn', 'margin_pct': margin} if near else {})})


def counters(ctx):
    o = ctx.options
    probes = _counter_test(ctx, 'counters.mgmt_probes', 'Denied host-service packets (source and intent unverified)', ['flow_host_service_deny'],
                           o['probes_warn_per_day'], o['probes_bad_per_day'], note='host-service deny counter observed; source, intent and affected services unverified - review management exposure and traffic evidence')
    try:   # research rule: a finding only while admin services face the internet; otherwise these are scans the firewall already drops
        cfg = ctx.config()
        internet = bestpractice.internet_facing_zones(cfg, o.get('internet_zones'))
        exposed = [i for i, z, _ in _admin_interfaces(cfg) if z in internet]
        if not exposed and probes['status'] != 'ok':
            probes = {**probes, 'status': 'info', 'summary': probes['summary']
                      + (' · no declared Internet-facing admin service in the assessed interfaces' if internet else ' · Internet-facing roles were not supplied; exposure was not assessed') + '; counter source and intent remain unverified'}
    except Exception:   # noqa: BLE001 - no config in this source: keep the plain counter verdict
        pass
    dot1q = _counter_test(ctx, 'counters.dot1q', 'VLAN-tag receive error counter (cause unverified)', ['flow_rcv_dot1q_tag_err'],
                          o['dot1q_warn_per_day'], o['dot1q_bad_per_day'], note='VLAN-tag receive errors observed; the affected port, VLAN and switch-side cause are unverified')
    try:   # 1.9.1 (firewall-fix lesson): name the trunks and the VLANs the firewall really has, so the switch-side allowed list is exact
        cfg = ctx.config()
        trunks = []
        for kind in ('ethernet', 'aggregate-ethernet'):
            for e in cfg.iterfind(f'.//network/interface/{kind}/entry'):
                l3 = e.find('layer3') if e.find('layer3') is not None else e.find('layer2')
                tags = sorted({int(t) for t in (u.findtext('tag') or '' for u in (l3.iterfind('units/entry') if l3 is not None else [])) if t.isdigit()})
                if tags:
                    trunks.append((e.get('name'), tags, l3 is not None and l3.find('ip/entry') is not None))
        if trunks and dot1q['status'] != 'ok':
            vl = lambda t: ','.join(str(x) for x in t)
            dot1q['advice'] = {'steps': [f"Compare packet/interface evidence with the captured tags on {n}: {vl(t)}"
                                         + ('; an untagged interface address is also configured' if native else '') for n, t, native in trunks]
                               + ['Identify the affected interface and VLAN before changing either side. Check the current switch allowed/native VLANs against intended design; this counter alone does not establish a trunk mismatch.'],
                               'verify': ['Compare two current counter readings and interface/packet evidence; confirm the error source before applying a VLAN change.']}
            dot1q['evidence']['trunks'] = {n: t for n, t, _ in trunks}
    except Exception:   # noqa: BLE001 - no configuration in this source
        pass
    out = [probes, dot1q,
           _counter_test(ctx, 'counters.non_syn', 'TCP packets without a session (asymmetric routing or idle timeouts)', ['flow_tcp_non_syn_drop'],
                         o['non_syn_warn_pct'], o['non_syn_bad_pct'], pct_of_pkts=True),
           _counter_test(ctx, 'counters.tcp_order', 'TCP out-of-order and out-of-window drops', ['tcp_drop_out_of_wnd', 'tcp_exceed_flow_seg_limit', 'tcp_out_of_sync'],
                         o['tcp_ooo_warn_pct'], o['tcp_ooo_bad_pct'], pct_of_pkts=True),
           _counter_test(ctx, 'counters.arp', 'ARP receive errors (several subnets on one VLAN, malformed ARP)', ['flow_arp_rcv_err'],
                         o['arp_err_warn_per_day'], o['arp_err_bad_per_day'])]
    return out


def _resolver(ip):
    """Optional (provider label, empty compatibility field) of a known public resolver (endpoints.json public_dns_resolvers), else ('', '')."""
    for x in registry.data().get('public_dns_resolvers', {}).get('providers', []):
        if ip in x['ips']:
            return x['provider'], x.get('suggest', '')
    return '', ''


def dns_mgmt(ctx):
    """Provider-neutral inventory and bounded counter observations, not a resolver-policy verdict."""
    cfg = ctx.config()
    ds = cfg.find('.//deviceconfig/system/dns-setting')
    servers = [v.strip() for v in ((ds.findtext('servers/primary') or '', ds.findtext('servers/secondary') or '') if ds is not None else ()) if v.strip()]
    proxy_name = (ds.findtext('dns-proxy-object') or '').strip() if ds is not None else ''
    scoped_proxies={e.get('name'):e for e in cfg.iterfind('.//dns-proxy/entry')}
    proxies = [scoped_proxies[proxy_name]] if proxy_name in scoped_proxies else []

    def captured_fields(node):
        # Retain explicit DNS settings, including version-dependent encrypted/proxy fields.
        # Input masking has already run; the public-result mask remains an additional boundary.
        out = {}
        def walk(e, path=''):
            here = path + '/' + e.tag + ("[@name='" + e.get('name') + "']" if e.get('name') else '')
            if not len(e):
                out[here] = (e.text or '').strip()
            for child in e:
                walk(child, here)
        if node is not None:
            walk(node)
        return out

    try:
        text = _text(ctx.get('dns_mgmt'))
        forwarded = _int(r'Queries forwarded to servers:\s*(\d+)', text)
        responses = _int(r'Responses received from servers:\s*(\d+)', text)
    except NotAvailable:
        forwarded = responses = None
    comparable = forwarded is not None and responses is not None
    gap = forwarded - responses if comparable else None
    gap_pct = round(100 * gap / forwarded, 2) if comparable and forwarded > 0 else None
    invalid = []
    canonical = []
    for value in servers:
        try:
            canonical.append(str(ipaddress.ip_address(value)))
        except ValueError:
            invalid.append(value)
    providers = {ip: _resolver(ip)[0] for ip in canonical if _resolver(ip)[0]}
    references = []
    for path in ('.//address/entry/fqdn', './/user-id-collector/server-monitor/entry/host',
                 './/user-id-collector/server-monitor/entry/network-address', './/server-profile//address',
                 './/server-profile//ip-address', './/server-profile//host',
                 './/log-settings/syslog/entry/server/entry/server', './/log-settings/http/entry/server/entry/address',
                 './/log-settings/email/entry/server/entry/gateway'):
        for entry in cfg.iterfind(path):
            value = (entry.text or '').strip()
            if not value:
                continue
            try:
                ipaddress.ip_address(value)
            except ValueError:
                references.append(dict(name=value, config_path=path))
    route = cfg.find('.//deviceconfig/system/route')
    routes = captured_fields(route)
    config = captured_fields(ds)
    proxy_fields = captured_fields(proxies[0]) if len(proxies) == 1 else {}
    unresolved = bool(proxy_name and len(proxies) != 1)
    ambiguous = bool(proxy_name and servers)
    if not servers and not proxy_name and forwarded is None and responses is None:
        raise NotAvailable('DNS configuration and management DNS counters')
    status = 'unknown' if invalid or unresolved or ambiguous else 'review' if gap not in (None, 0) else 'ok' if comparable and forwarded > 0 else 'info'
    server_text = ', '.join(ip + (' (' + providers[ip] + ')' if ip in providers else '') for ip in canonical)
    summary = ('DNS servers: ' + server_text if servers else 'DNS proxy object: ' + proxy_name if proxy_name else 'DNS resolver configuration not recorded')
    if proxy_name and servers:
        summary += '; both direct servers and a proxy reference are recorded; confirm the active selection'
    elif unresolved:
        summary += '; matching proxy definition is missing or duplicated'
    elif proxy_name:
        summary += '; captured proxy settings retained, including split-DNS and inheritance fields'
    if invalid:
        summary += '; invalid resolver address field(s) recorded'
    if comparable:
        summary += f' · counters: {forwarded:,} queries forwarded / {responses:,} responses received'
        if gap:
            summary += f'; difference {gap:,} (cumulative counters; not a measured DNS failure or packet-loss rate)'
        elif forwarded:
            summary += '; recorded counters match'
        else:
            summary += '; no forwarded-query activity in these counters'
    elif forwarded is not None or responses is not None:
        summary += ' · counter pair incomplete; response difference not calculated'
    else:
        summary += ' · query/response counters are not in this file'
    summary += '; resolver provider, address range and name suffix do not determine suitability'
    evidence = dict(servers=servers, providers=providers, proxy_object=proxy_name or None,
                    dns_settings=config, proxy_settings=proxy_fields, proxy_definition_matches=len(proxies),
                    name_dependencies=references, service_route_settings=routes,
                    forwarded=forwarded, responses=responses, response_gap=gap, response_gap_pct=gap_pct,
                    loss_pct=None, invalid_resolver_addresses=invalid,
                    policy_candidates=[], effective_policy='not assessed',
                    policy_basis='Service-route, destination overrides, address-family and effective-policy evaluation require separate evidence.',
                    assessment_basis='Captured DNS configuration and cumulative counter pair; no resolver vendor or public/private mixture is required.',
                    scope_limit='This check does not verify DNS answers, split-horizon correctness, failover, encrypted transport or current reachability.')
    advice = dict(steps=['Review the captured DNS settings against the organisation’s resolution, filtering and availability requirements. Preserve approved internal, public, split-DNS, proxy and inherited resolver designs.',
                        'Validate required names through the configured resolver path and inspect current DNS counters, service routes and any destination overrides before changing settings.'],
                  cli=[], verify=['Compare a new counter sample over a known interval and verify required internal and external names using an approved test.'])
    return [result('system.dns', 'system', 'Firewall DNS configuration and captured counters', status, summary, evidence, advice=advice if status in ('review', 'unknown') else None)]


VPN_APPS = {'ike', 'ipsec-esp', 'ipsec-esp-udp', 'ipsec', 'ipsec-ah'}


def _vpn_peer_rule(r, cfg, local_ips):
    """Identify a possible VPN-peer rule; owner purpose and lifecycle remain unverified."""
    apps = set(bestpractice.m(r, 'application'))
    if r.findtext('action') != 'allow' or not apps or not apps <= VPN_APPS:
        return False
    return any(v.split('/')[0] in local_ips for v in bestpractice.addr_values(cfg, bestpractice.m(r, 'destination')))


def rule_hits(ctx):
    """TSF-POL-01: rule-hit-count db joined with the running config (default rules have no uuid in the config)."""
    t = ctx.get('rule_hits')
    cfg = ctx.config()
    uuid = {r.get('uuid'): r for r in cfg.iterfind('.//rulebase/security/rules/entry') if r.get('uuid')}
    local_ips = {v.split('/')[0] for g in cfg.iterfind('.//network/ike/gateway/entry')
                 for v in bestpractice.addr_values(cfg, [(g.findtext('local-address/ip') or '').strip()]) if v}
    now = _now(ctx).timestamp()
    zero, stale, kept, observations = [], [], [], []
    for line in t.splitlines():
        f = line.split('|')
        if len(f) < 12 or f[2] != '13' or f[0] not in uuid:
            continue
        r = uuid[f[0]]
        if (r.findtext('disabled') or 'no') == 'yes':
            continue
        hits, last, reset, created = int(f[4] or 0), int(f[5] or 0), int(f[6] or 0), int(f[8] or 0)
        age = (now - max(created, reset)) / 86400 if max(created, reset) else None
        observations.append(dict(rule=f[3], uuid=f[0], action=r.findtext('action'), captured_hits=hits, last_hit_epoch=last or None,
                                 last_reset_epoch=reset or None, created_epoch=created or None, counter_period_start_epoch=max(created, reset) or None,
                                 period_basis='later captured creation/reset timestamp; complete counter history and business cycle unverified'))
        quiet = (hits == 0 and age and age > ctx.options['zero_hit_min_age_days']) or (last and (now - last) / 86400 > ctx.options['stale_rule_days'])
        if quiet and local_ips and _vpn_peer_rule(r, cfg, local_ips):
            kept.append((f[3], hits))
        if hits == 0 and age and age > ctx.options['zero_hit_min_age_days']:
            zero.append((f[3], r.findtext('action'), int(age)))
        elif last and (now - last) / 86400 > ctx.options['stale_rule_days']:
            stale.append((f[3], int((now - last) / 86400)))
    st = 'review' if zero or stale else 'ok' if observations else 'unknown'
    return [result('policy.rule_hits', 'policy', 'Rule-usage evidence and lifecycle review', st,
                   (f"{len(zero)} rule(s) with zero captured hits: " + ', '.join(f"'{n}' ({a}, {d} days since captured creation/reset)" for n, a, d in zero) if zero else 'no zero-hit lifecycle candidate in the captured counter records' if observations else 'no matched rule-counter records; usage not established')
                   + (f" · {len(stale)} not hit for over {ctx.options['stale_rule_days']} days: " + ', '.join(f"'{n}' ({d} d)" for n, d in stale) if stale else '')
                   + (f" · VPN-peer candidates: {', '.join(repr(n) for n, _ in kept)}; standby/on-demand purpose requires owner review" if kept else '')
                   + '; zero/stale captured hits do not establish historical non-use or safe removal',
                   {'zero_hit': [dict(rule=n, action=a, age_days=d) for n, a, d in zero], 'stale': [dict(rule=n, days_since_hit=d) for n, d in stale],
                    'vpn_peer_rules_kept': [dict(rule=n, hits=h) for n, h in kept], 'counter_observations': observations, 'owner_purpose': 'unverified'},
                   advice={'steps': ['Review the exact captured hit/reset/last-hit period, rule purpose, standby and seasonal use with the owner. Collect representative traffic and dependency evidence before deciding whether any rule should change. No disable/delete action is selected.'], 'cli': [], 'verify': [], 'impact': 'Read-only lifecycle review; no configuration change is established.'})]


# ---------------------------------------------------------------- site-to-site VPN tunnels (1.9.5, PH-201 / PH-202 / PH-127)
# Owner, 19 Oct 2026 (a tunnel that worked on demand was reported as down): one tunnel was not working, the other three were.
# A tunnel without an IPsec SA right now is NOT down by itself - an on-demand tunnel is idle between uses. DOWN needs failure evidence:
# negotiations that keep failing since the last successful start, named in plain words (which phase, what the peer did not offer).
VPN_UP = ('ike-nego-p2-succ', 'ikev2-nego-child-su', 'ipsec-key-install')   # an IPsec SA was installed (event ids are cut short in a TSF)
IANA = {   # IKEv2 transform ids (RFC 7296 / IANA registry) - debug lines of ikemgr name the peer's offer only by number
    'ENCR': {3: '3DES', 12: 'AES-CBC', 13: 'AES-CTR', 14: 'AES-CCM-8', 15: 'AES-CCM-12', 16: 'AES-CCM-16', 18: 'AES-GCM-8', 19: 'AES-GCM-12',
             20: 'AES-GCM-16', 28: 'ChaCha20-Poly1305'},
    'PRF': {1: 'HMAC-MD5', 2: 'HMAC-SHA1', 4: 'AES128-XCBC', 5: 'HMAC-SHA2-256', 6: 'HMAC-SHA2-384', 7: 'HMAC-SHA2-512'},
    'INTEG': {1: 'HMAC-MD5-96', 2: 'HMAC-SHA1-96', 5: 'AES-XCBC-96', 12: 'HMAC-SHA2-256-128', 13: 'HMAC-SHA2-384-192', 14: 'HMAC-SHA2-512-256'},
    'DH': {1: 'group 1', 2: 'group 2', 5: 'group 5', 14: 'group 14', 15: 'group 15', 16: 'group 16', 19: 'group 19', 20: 'group 20', 21: 'group 21'}}
VPN_WHAT = {'encryption': 'encryption', 'hashing': 'hash algorithm', 'authentication': 'authentication', 'integrity': 'integrity', 'dh': 'DH group'}


def vpn_cause(e):
    """(kind, plain words, phase) of a failed VPN negotiation in a system-log event, or None when the event is no failure. kind: mismatch
    (proposals differ), proxy-id, auth, no-reply (the peer does not answer), v1-fallback (no IKEv2 answer, IKEv1 tried), other. phase: 1 / 2 / 0."""
    d, ev = e.get('description', ''), e.get('eventid', '')
    m = re.search(r"Configured ([A-Za-z -]+?) \\?'([^'\\]+)\\?' was not presented in the (IKE|IPSec phase-2) proposal", d)
    if m:
        what = VPN_WHAT.get(m.group(1).split()[0].lower(), m.group(1))
        p1 = m.group(3) == 'IKE'
        offer = re.search(r'\(the peer offers ([^)]+)\)', d)
        return 'mismatch', (f"{'phase 1 (IKE)' if p1 else 'phase 2 (IPsec)'}: the peer does not offer {m.group(2)} ({what}), which this firewall requires"
                            + (f" - it offers {offer.group(1)}" if offer else '')), 1 if p1 else 2
    m = re.search(r'received KE type (\d+), expected (\d+)', d)
    if m:
        return 'mismatch', f"phase 2 (IPsec): the peer offers DH group {m.group(1)} for PFS, this firewall expects group {m.group(2)}", 2
    if re.search(r"no proposal chosen|NO_PROPOSAL_CHOSEN|proposal doesn't match", d, re.I):
        return 'mismatch', 'no common proposal - the two ends share no algorithm set', 0
    m = re.search(r'matching phase-2 tunnel for received proxy ID\. received local id: (\S+).*?received remote id: (\S+)', d)
    if m:
        return 'proxy-id', f"proxy-ID mismatch: the peer asks for local {m.group(1)} / remote {m.group(2)}, which matches no proxy ID here", 2
    if re.search(r'TS_UNACCEPTABLE|traffic selector', d, re.I):
        return 'proxy-id', 'the peer rejects the traffic selectors (proxy IDs)', 2
    if re.search(r'AUTHENTICATION_FAILED|authentication (?:failed|failure)|pre-shared key mismatch', d, re.I):
        return 'auth', 'authentication failed - the pre-shared key or certificate differs between the two ends', 1
    if 'IKE_SA_INIT retransmission failed' in d:
        return 'v1-fallback', 'the peer did not answer IKEv2 - this firewall fell back to IKEv1', 1
    if re.search(r'Due to timeout|retransmission count exceeded|no response from', d, re.I):
        return 'no-reply', 'the peer did not answer (IKE timed out)', 1
    if 'dpd' in ev or 'Dead peer' in d or 'determined by DPD' in d:
        return 'no-reply', 'the peer stopped answering (dead peer detection)', 0
    if ev.startswith(('ike-config', 'keymgr', 'ike-daemon')):   # IKE daemon start / config load - not one tunnel
        return None
    if re.search(r'-fail|-fa$', ev) or ' is failed' in d:
        return 'other', d[:140], 0
    return None


def _ike_debug(text):
    """Debug lines of ikemgr-ng.log (only when IKE debug logging was on): 'transform ID doesn't match: ENCR my AES256-CBC[12], peer [20]' names
    the peer's offer by IANA number -> system-log-like events the cause / gateway logic reads (time, object=gateway, description)."""
    out = []
    for line in (text or '').splitlines():
        m = re.search(r"transform ID doesn't match: (ENCR|PRF|INTEG|DH) my (\S+?)\[(\d+)\], peer \[(\d+)\]", line)
        w = None if m else re.search(r"\[([A-Za-z0-9_.-]+):\d+\] IKEv2 proposal doesn't match", line)   # warning level: no detail, gateway named
        if not (m or w):
            continue
        ts = re.match(r'(\d{4})-(\d\d)-(\d\d)[ T](\d\d:\d\d:\d\d)', line)
        gw = re.search(r'\[([A-Za-z0-9_.-]+):\d+\]', line)
        g = gw.group(1) if gw else ''
        if m:
            peer = IANA.get(m.group(1), {}).get(int(m.group(4)), f'id {m.group(4)}')
            what = {'ENCR': 'encryption', 'PRF': 'PRF', 'INTEG': 'integrity', 'DH': 'DH group'}[m.group(1)]
            d = f"[{g}]: Configured {what} '{m.group(2)}' was not presented in the IKE proposal (the peer offers {peer})"
        else:
            d = f"[{g}]: IKEv2 proposal doesn't match"
        out.append(dict(time=f'{ts.group(1)}/{ts.group(2)}/{ts.group(3)} {ts.group(4)}' if ts else '', subtype='vpn', eventid='ike-log',
                        object=g, severity='warning', description=d))
    return out


def _vpn_config(cfg):
    """Enabled IKE gateways {name: {peer, version, profile}} and auto-key IPsec tunnels {name: {gateway, profile, proxies}} of the config."""
    gws = {}
    for g in cfg.iterfind('.//network/ike/gateway/entry'):
        if g.findtext('disabled') == 'yes':
            continue
        peer = (g.findtext('peer-address/ip') or g.findtext('peer-address/fqdn') or ('dynamic' if g.find('peer-address/dynamic') is not None else '')).split('/')[0]
        gws[g.get('name')] = dict(peer=peer, version=g.findtext('protocol/version') or '',
                                  profile=g.findtext('protocol/ikev2/ike-crypto-profile') or g.findtext('protocol/ikev1/ike-crypto-profile') or '')
    tuns = {}
    for t in cfg.iterfind('.//network/tunnel/ipsec/entry'):
        gw = t.find('auto-key/ike-gateway/entry')
        if t.findtext('disabled') == 'yes' or gw is None or gw.get('name') not in gws:
            continue
        tuns[t.get('name')] = dict(gateway=gw.get('name'), profile=t.findtext('auto-key/ipsec-crypto-profile') or '',
                                   proxies=[(p.get('name'), p.findtext('local') or '', p.findtext('remote') or '') for p in t.iterfind('auto-key/proxy-id/entry')])
    return gws, tuns


def _vpn_gateway(e, gws, tuns, by_ip):
    """The IKE gateway a VPN event belongs to: '[gateway]:' / '[tunnel]:' prefix, 'for gateway X', the peer address in the SA text, or the
    object field (cut to a few characters in a tech support file - used only when it names exactly one gateway). None = not tied to one."""
    d = e.get('description', '')
    m = re.match(r'\[([^\]:]+)', d)
    if m:
        if m.group(1) in gws:
            return m.group(1)
        if m.group(1) in tuns:
            return tuns[m.group(1)]['gateway']
    m = re.search(r'for gateway (\S+)', d)
    if m and m.group(1) in gws:
        return m.group(1)
    for ip in re.findall(r'(\d+\.\d+\.\d+\.\d+)\[\d+\]', d):
        if ip in by_ip:
            return by_ip[ip]
    o = e.get('object') or ''
    if o in gws:
        return o
    if o in tuns:
        return tuns[o]['gateway']
    hits = [g for g in gws if len(o) >= 4 and g.startswith(o)]
    return hits[0] if len(hits) == 1 else None


def _fmt_t(t):
    return t.strftime('%Y-%m-%d %H:%M') if t else ''


def vpn_tunnels(ctx):
    """network.vpn_tunnels (1.9.5): every enabled site-to-site IPsec tunnel judged from what the input shows - the tunnel state now (show
    vpn flow: active = IPsec SA installed) and the VPN events of the system log (successful starts, failed negotiations and their cause).
    Words: UP (IPsec SA now) · IDLE (no IPsec SA now, no failure since the last start - comes up when traffic needs it, not a fault) ·
    DOWN (negotiations keep failing since the last start, last 24 h - the cause named) · NOT UP (the last attempts failed, none since) ·
    NOT STARTED (no negotiation in the log - unused, or nothing starts it). FAILED only with failure evidence."""
    cfg = ctx.config()
    gws, tuns = _vpn_config(cfg)
    if not tuns:
        return [result('network.vpn_tunnels', 'network', 'Site-to-site VPN tunnels', 'info', 'no site-to-site IPsec tunnel configured', {'tunnels': []})]
    flow = ctx.try_get('vpn_flow')
    sl = ctx.try_get('syslog') or []
    debug = _ike_debug(ctx.try_get('ike_log') or '')
    if flow is None and not sl and not debug:
        raise NotAvailable('vpn_flow')
    o = ctx.options
    ref = _now(ctx)
    recent = ref - dt.timedelta(hours=o['vpn_fail_recent_h'])
    vev = [e for e in sl if e.get('subtype') == 'vpn'] + debug
    info_in_log = any(str(e.get('severity', '')).startswith('info') for e in vev) or any(str(e.get('severity', '')).startswith('info') for e in sl[:5000])
    times = [_t(e) for e in sl[:1]] + [_t(e) for e in sl[-1:]]
    days = (max(times) - min(times)).days + 1 if all(times) and times else None
    by_ip = {g['peer']: n for n, g in gws.items() if g['peer']}
    per = {}
    for e in vev:
        g = _vpn_gateway(e, gws, tuns, by_ip)
        if g:
            per.setdefault(g, []).append(e)
    rows = []
    for name, t in sorted(tuns.items()):
        g = t['gateway']
        evs = per.get(g, [])
        ups = [_t(e) for e in evs if e['eventid'].startswith(VPN_UP) and _t(e)]
        fails = [(_t(e), c) for e in evs for c in [vpn_cause(e)] if c and _t(e)]
        last_up = max(ups) if ups else None
        after = [f for f in fails if not last_up or f[0] > last_up]
        cur = [f for f in after if f[0] >= recent]
        f24 = [f for f in fails if f[0] >= recent]
        fl = [r for r in flow if r['tunnel'] == name] if flow is not None else None
        act = sum(r['state'] == 'active' for r in fl) if fl is not None else 0
        now = None if fl is None else 'up' if fl and act == len(fl) else 'partly' if act else 'not up'
        peer = gws[g]['peer']

        def causes(fs):
            cnt = {}
            for tm, (k, w, ph) in fs:
                c = cnt.setdefault(w, dict(kind=k, words=w, phase=ph, count=0, first=tm, last=tm))
                c['count'] += 1
                c['first'], c['last'] = min(c['first'], tm), max(c['last'], tm)
            return sorted(cnt.values(), key=lambda c: (-c['count'], c['words']))
        if now in ('up', 'partly'):
            word = 'up' if now == 'up' else f'partly up ({act} of {len(fl)} proxy IDs)'
            st = 'warn' if now == 'partly' or len(f24) >= o['vpn_flap_min'] else 'ok'
            cs = causes(f24)
            text = f"{name} ({peer}): {word}" + (f" - but {len(f24):,} failed negotiations in the last {o['vpn_fail_recent_h']} h: {cs[0]['words']}" if st == 'warn' and cs else '')
        elif cur:
            word, st, cs = 'down', 'bad', causes(after)
            text = (f"{name} ({peer}): DOWN - {cs[0]['words']} ({cs[0]['count']:,} times since {_fmt_t(cs[0]['first'])}, last {_fmt_t(cs[0]['last'])})"
                    + (f"; also: {cs[1]['words']} ({cs[1]['count']:,})" if len(cs) > 1 else '')
                    + (f" · last up {_fmt_t(last_up)}" if last_up else ' · not up once in the log' if info_in_log else ''))
        elif after:
            word, st, cs = 'not up - last attempts failed', 'warn', causes(after)
            text = f"{name} ({peer}): not up - the last attempts failed: {cs[0]['words']} (last {_fmt_t(cs[0]['last'])}), none in the last {o['vpn_fail_recent_h']} h"
        elif last_up:
            word, st, cs = 'idle', 'ok', []
            text = f"{name} ({peer}): idle - " + ('no IPsec SA now, ' if now else '') + f"last up {_fmt_t(last_up)}; it comes up when traffic needs it (not a fault)"
        elif now is None and not evs:
            word, st, cs = 'unknown', 'info', []
            text = f"{name} ({peer}): no tunnel state in this input and no negotiation in its log"
        elif not info_in_log:
            word, st, cs = 'idle', 'ok', []
            text = f"{name} ({peer}): no IPsec SA now and no failure in the log (this log holds warnings only, so the last start is not visible)"
        else:
            word, st, cs = 'not started', 'info', []
            text = f"{name} ({peer}): not up, no negotiation in the {days or '?'} days of the log - unused, or nothing starts it"
        rows.append(dict(tunnel=name, gateway=g, peer=peer, state=word, status=st, now=now, last_up=_fmt_t(last_up), text=text,
                         failures=len(fails), failures_recent=len(f24), causes=[{k: (_fmt_t(v) if k in ('first', 'last') else v) for k, v in c.items()} for c in cs[:3]],
                         ike_profile=gws[g]['profile'], ipsec_profile=t['profile'], ike_version=gws[g]['version']))
    order = {'bad': 0, 'warn': 1, 'info': 2, 'ok': 3}
    rows.sort(key=lambda r: (order[r['status']], r['tunnel']))
    st = 'bad' if any(r['status'] == 'bad' for r in rows) else 'warn' if any(r['status'] == 'warn' for r in rows) else \
        'ok' if any(r['status'] == 'ok' for r in rows) else 'info'
    count = {}
    for r in rows:
        k = r['state'].split(' (')[0].split(' -')[0]
        count[k] = count.get(k, 0) + 1
    basis = ', '.join(x for x in ('tunnel state now (show vpn flow)' if flow is not None else '', f"system log ({days} days)" if sl and days else '',
                                   'IKE debug log' if debug else '') if x)
    summary = f"{len(rows)} site-to-site tunnel{'s' if len(rows) != 1 else ''}: " + ', '.join(f"{n} {k}" for k, n in count.items()) + ' · ' \
        + '; '.join(r['text'] for r in rows[:12]) + (f" · and {len(rows) - 12} more" if len(rows) > 12 else '')
    steps = []
    for r in rows:
        if r['status'] not in ('bad', 'warn') or not r['causes']:
            continue
        c = r['causes'][0]
        if c['kind'] == 'mismatch':
            prof = (r['ike_profile'] and f"IKE Crypto > {r['ike_profile']}") if c['phase'] == 1 else (r['ipsec_profile'] and f"IPSec Crypto > {r['ipsec_profile']}") if c['phase'] == 2 else ''
            steps.append(f"{r['tunnel']}: {c['words']}. " + (f"Network > Network Profiles > {prof}: " if prof else 'Compare the IKE and IPSec crypto profiles of both ends: ')
                         + 'offer an algorithm set both ends support (or change the peer) - both ends in one change window.')
        elif c['kind'] == 'proxy-id':
            hb = [f"{p}: {x} has host bits set - the peer reads it as {ipaddress.ip_network(x, strict=False)}" for p, l, rm in tuns[r['tunnel']]['proxies']
                  for x in (l, rm) if '/' in x and _host_bits(x)]
            steps.append(f"Network > IPSec Tunnels > {r['tunnel']} > Proxy IDs: local and remote must mirror the peer's exactly ({c['words']})" + (' · ' + '; '.join(hb) if hb else ''))
        elif c['kind'] == 'auth':
            steps.append(f"Network > Network Profiles > IKE Gateways > {r['gateway']}: re-enter the pre-shared key on both ends (or check the certificate and peer ID).")
        elif c['kind'] == 'v1-fallback':
            steps.append(f"Network > Network Profiles > IKE Gateways > {r['gateway']}: the peer {r['peer']} does not answer IKEv2 - set the IKE version both ends use "
                         "(IKEv2 only when the peer supports it) instead of a preferred-with-fallback setting, and check that the peer lets this firewall's IKE in.")
        elif c['kind'] == 'no-reply':
            steps.append(f"{r['tunnel']}: the peer {r['peer']} does not answer - check that it is up and reachable on UDP 500 / 4500 and that its policy lets this "
                         "firewall's IKE in (on this side: see 'VPN peers can start their tunnels').")
        else:
            steps.append(f"{r['tunnel']}: {c['words']} - read the VPN lines of the system log for {r['gateway']} (Monitor > Logs > System, subtype vpn).")
    adv = {'steps': steps[:8], 'verify': ['Network > IPSec Tunnels: the tunnel status turns green (or: show vpn ipsec-sa)',
                                          "Monitor > Logs > System: ( subtype eq vpn ) - 'IPSec key installed' for the tunnel, no new failures"]} if steps else None
    return [result('network.vpn_tunnels', 'network', 'Site-to-site VPN tunnels', st, summary,
                   {'tunnels': rows, 'basis': basis, 'log_holds_successes': info_in_log, 'fail_window_h': o['vpn_fail_recent_h']},
                   'Fix the DOWN tunnel(s) first: the cause is named per tunnel. An idle tunnel without an IPsec SA is not a fault - it comes up when traffic needs it.'
                   if st in ('bad', 'warn') else '', adv)]


def _host_bits(x):
    try:
        return ipaddress.ip_network(x, strict=True) and False
    except ValueError:
        return True


# --- decryption readiness and internet link use (1.9.6, PH-111 / PH-210) ------------------------------------------------------------------
def _rate(mbps):
    return f'{mbps / 1000:.2f} Gbit/s'.replace('.00 ', ' ') if mbps >= 1000 else f'{mbps:.1f} Mbit/s' if mbps < 10 else f'{mbps:.0f} Mbit/s'


def _config_default_routes(cfg):
    """Static default routes in the configuration -> [{vr, nexthop, interface}] - the fallback when the input holds no runtime routing table
    (a configuration export; advanced routing uses other command names). A route without an interface gets the interface whose subnet
    holds the next hop."""
    rows = []
    for xp, sub in (('.//network/virtual-router/entry', 'routing-table/ip/static-route/entry'),
                    ('.//network/logical-router/entry', 'vrf/entry/routing-table/ip/static-route/entry')):
        for vr in cfg.iterfind(xp):
            for e in vr.iterfind(sub):
                if (e.findtext('destination') or '').strip() == '0.0.0.0/0':
                    rows.append(dict(vr=vr.get('name') or '', nexthop=(e.findtext('nexthop/ip-address') or '').strip(),
                                     interface=(e.findtext('interface') or '').strip(), active=True, flags=['config']))
    for r in rows:
        if not r['interface'] and r['nexthop']:
            try:
                hop = ipaddress.ip_address(r['nexthop'])
            except ValueError:
                continue
            for e in cfg.iter('entry'):
                n = e.get('name') or ''
                if parse.IFACE_NAME.match(n):
                    for ip in e.findall('layer3/ip/entry') + e.findall('ip/entry'):
                        try:
                            if hop in ipaddress.ip_network(ip.get('name') or '', strict=False):
                                r['interface'] = n
                        except ValueError:
                            pass
    return rows


def _decrypt_rules(cfg):
    return [e.get('name') for e in cfg.iterfind('.//rulebase/decryption/rules/entry') if e.findtext('disabled') != 'yes'
            and e.findtext('action') == 'decrypt' and e.find('type/ssl-forward-proxy') is not None]


def _dp_busiest(rm):
    """(busiest period's load averaged over the data cores, data cores, periods, highest single-core maximum) or None."""
    cores = [v for dp in ((rm or {}).get('dps') or {}).values() for v in dp.values() if v['avg']]
    if not cores:
        return None
    n = min(len(v['avg']) for v in cores)
    if not n:
        return None
    per = [sum(v['avg'][i] for v in cores) / len(cores) for i in range(n)]
    return round(max(per), 1), len(cores), n, max(max(v['max'] or [0]) for v in cores)


def decryption_readiness(ctx):
    """Can this firewall take SSL forward-proxy decryption for its default-route interface (owner 18 Oct 2026: check that a branch firewall has
    enough decryption capacity for its default-route interface)? Judged from the input only:
      * the default-route interface = the interface of the active default route (runtime routing table; the configured static default route when the
        input has no table), its port speed or the contracted rate the owner gives (options link_rate_mbps: a number, or {interface: Mbit/s});
      * its use = ITS OWN byte counters over the time they ran (since the restart) - never 'show session info' throughput, which adds up every
        interface, internal zones included (a branch firewall, 19 Oct 2026: 757 Mbit/s there while the 1 Gbit/s internet port carried 116 in / 34 out);
      * dataplane load = the busiest hour of the last 24 hours and the busiest day of the last 7 days, averaged over the cores that carry
        traffic (one core at 100 % for a minute is one large flow, not a full firewall);
      * sessions, and the decryption state: enabled forward-proxy decrypt rules, 'Forward Proxy Ready', a rule that blocks QUIC.
    Limits (in the evidence): the counter average includes nights and weekends (not the busy hour - only two readings over time give that);
    the model's capacity WITH decryption is not in the input; resource history and counters start again at a restart.
    WARNING: decrypt rules while the forward proxy is not ready; decrypting without a QUIC block; the busiest hour at or over
    dp_busy_warn_pct; the link's average since the restart at or over link_busy_warn_pct. Otherwise OK while decrypting, INFO when not."""
    o, cfg = ctx.options, ctx.config()
    sysi = ctx.try_get('system', {}) or {}
    up = parse.uptime_s(sysi.get('uptime'))
    routes = [r for r in (ctx.try_get('routes') or []) if r['active']]
    basis = 'routing table'
    if not routes:
        routes, basis = [r for r in _config_default_routes(cfg) if r['interface']], 'configured static default route'
    speeds, counters = ctx.try_get('iface_hw') or {}, ctx.try_get('iface_counters') or {}
    hour, day = _dp_busiest(ctx.try_get('rm_hour')), _dp_busiest(ctx.try_get('rm_day'))
    if not counters and not hour and not day:
        raise NotAvailable('interface counters or dataplane load')
    sess, ssl = ctx.try_get('session_info') or {}, ctx.try_get('ssl_setting') or {}
    rules, cov = _decrypt_rules(cfg), bestpractice.quic_coverage(cfg)
    quic = cov['quic_rule'] or cov['udp_rule']
    gap = bool(cov['quic_rule'] and not cov['udp_rule'] and cov['unknown_udp_rules'])
    owner = o.get('link_rate_mbps')
    problems, facts, links, limits = [], [], [], []
    for r in {r['interface']: r for r in routes}.values():
        name = r['interface']
        port = (speeds.get(name) or speeds.get(name.split('.')[0]) or {}).get('mbps')
        given = owner.get(name, owner.get('*')) if isinstance(owner, dict) else owner
        rate, rbasis = (float(given), 'contracted rate (given)') if given else (port, 'port speed') if port else (None, '')
        rword = (f"contracted {_rate(rate)}, given" + (f"; port {_rate(port)}" if port else '') if given else f"{_rate(rate)} port") if rate else 'speed not known'
        c = counters.get(name)
        row = dict(interface=name, vr=r['vr'], nexthop=r['nexthop'], port_mbps=port, rate_mbps=rate, rate_basis=rbasis)
        if name.startswith('tunnel'):
            facts.append(f"default route through {name} - the link under the tunnel is not named in this input")
        elif c and up:
            i, out = c['rx'] * 8 / up / 1e6, c['tx'] * 8 / up / 1e6
            row.update(rx_bytes=c['rx'], tx_bytes=c['tx'], seconds=up, avg_in_mbps=round(i, 2), avg_out_mbps=round(out, 2))
            pct = ''
            if rate:
                row.update(pct_in=round(100 * i / rate, 1), pct_out=round(100 * out / rate, 1))
                pct = (f" ({row['pct_in']:g} % / {row['pct_out']:g} % of the {'contracted rate' if given else 'port'}; "
                       + ('an average, nights included - not the busy hour)' if up >= 86400 else 'a short sample since the restart - not the busy hour)'))
                if max(row['pct_in'], row['pct_out']) >= o['link_busy_warn_pct']:
                    problems.append(f"the default-route interface {name} is busy: {max(row['pct_in'], row['pct_out']):g} % of its {rbasis.split(' (')[0]} on average since the "
                                    "restart, nights included - decryption cannot add capacity to the link")
            ago = f'{up / 86400:.0f} days' if up >= 2 * 86400 else f'{up / 3600:.0f} hours' if up >= 2 * 3600 else f'{max(1, round(up / 60))} minutes'
            facts.append(f"default-route interface {name} ({rword}): average {_rate(i)} in / {_rate(out)} out since the restart {ago} ago{pct}")
        else:
            facts.append(f"default-route interface {name} ({rword}): no byte counters in this input")
        links.append(row)
    if not routes:
        facts.append('no default route found - the default-route interface is not known')
    dp = {}
    if hour or day:
        dp = dict(busiest_hour_pct=hour and hour[0], busiest_day_pct=day and day[0], data_cores=(hour or day)[1],
                  hours=hour and hour[2], days=day and day[2], highest_core_peak_pct=max(x[3] for x in (hour, day) if x))
        busy = max(x[0] for x in (hour, day) if x)
        facts.append('dataplane: ' + ', '.join(w for w in (f'busiest hour of the last 24 hours {hour[0]:g} %' if hour else '',
                                                           f'busiest day of the last 7 days {day[0]:g} %' if day else '') if w)
                     + f" (average over {dp['data_cores']} cores)")
        if busy >= o['dp_busy_warn_pct']:
            problems.append(f"the dataplane is already busy ({busy:g} % at the busiest {'hour' if hour and hour[0] == busy else 'day'}) - decryption adds work on "
                            "every decrypted session" + ('' if rules else '; size it before turning it on'))
    if sess.get('max'):
        facts.append(f"sessions {sess.get('active') or 0:,} of {sess['max']:,} ({100 * (sess.get('active') or 0) / sess['max']:.1f} %)"
                     + (f", {sess['cps']:,} new a second" if sess.get('cps') is not None else ''))
    if sess.get('kbps') is not None:
        facts.append(f"'show session info' throughput ({_rate(sess['kbps'] / 1000)}) adds up all interfaces, internal zones too - it is not the default-route interface")
    ready = ssl.get('forward_proxy_ready', '')
    if rules:
        dec = f"captured enabled forward-proxy decrypt rules: {len(rules)}" + (f" (Forward Proxy Ready: {ready})" if ready else '')
        if ready == 'no':
            problems.append(f"{len(rules)} forward-proxy decrypt rule{'s are' if len(rules) != 1 else ' is'} enabled, but the firewall reports Forward Proxy "
                            "Ready: no; current readiness fault observed, certificate/configuration cause requires diagnosis")
    else:
        dec = 'decryption not in use (no forward-proxy decrypt rules)'
    facts.insert(0, dec)
    facts.append(('QUIC deny-rule candidates (' + '; '.join(w for w in (f"application quic: rule '{cov['quic_rule']}'" if cov['quic_rule'] else '',
                                                           f"UDP 443: rule '{cov['udp_rule']}'" if cov['udp_rule'] else '') if w) + ')'
                  + (f"; unknown-udp allow references: {', '.join(repr(x) for x in cov['unknown_udp_rules'][:4])}" if gap else ''))
                 if quic else 'no QUIC deny-rule reference found by this scan')
    facts.append('QUIC blocking, bypass and actual decryption coverage unverified; rule order, full match conditions, traffic and inspection design require review')
    limits += ['the link average runs since the restart, nights and weekends included - not the busy hour (only two readings over time show that)',
               "this input does not hold the model's capacity with decryption - ask Palo Alto Networks or a partner to size it for this model",
               'counters and the load history start again at every restart']
    st = 'warn' if problems else 'review' if rules else 'info'
    steps = ['Review inspection requirements, exclusions, alternative inspection and full policy/traffic evidence before changing decryption or QUIC policy. Configuration references do not establish blocked or bypassing traffic.']
    for p in problems:
        if 'Forward Proxy Ready' in p:
            steps.append('Verify the current Forward Proxy Ready state and diagnose the reported readiness fault, including relevant certificates and configuration. Change certificate flags only after confirming the cause and required inspection design.')
        elif 'dataplane' in p:
            steps.append('Start decryption with a few URL categories or user groups and watch the dataplane load for a week before widening it '
                         '(CLI: show running resource-monitor hour last 24).')
        elif 'default-route interface' in p:
            steps.append('Read the link use over a busy hour (Monitor > ACC, or two readings of the interface counters) and check the contracted rate with the provider.')
    adv = {'steps': steps, 'verify': ['show system setting ssl-decrypt setting: Forward Proxy Ready: yes',
                                      'show running resource-monitor hour last 24: the busiest hour stays below '
                                      f"{o['dp_busy_warn_pct']} % after decryption starts"]} if steps else None
    summary = ' · '.join(problems + facts) if problems else ' · '.join(facts)
    return [result('capacity.decryption_readiness', 'capacity', 'Decryption readiness and default-route interface use', st, summary,
                   {'internet_links': links, 'route_basis': basis, 'dataplane': dp, 'sessions': sess, 'session_info_kbps': sess.get('kbps'),
                    'decryption': {'forward_proxy_rules': rules[:50], 'forward_proxy_ready': ready, 'quic_block_rule': cov['quic_rule'],
                                   'udp443_block_rule': cov['udp_rule'], 'unknown_udp_allow_rules': cov['unknown_udp_rules'][:20],
                                   'policy_basis': 'configuration candidates only', 'effective_policy': 'unverified', 'inspection_coverage': 'unverified'},
                    'problems': problems, 'limits': limits},
                   'Fix the decryption setup named first.' if st == 'warn' and (rules or ready) else '', adv)]


LIMITS = [  # platform.xml limit key, config count (xpath), label
    ('max-address', './/address/entry', 'address objects'), ('max-address-group', './/address-group/entry', 'address groups'),
    ('max-service', './/service/entry', 'service objects'), ('max-policy-rule', './/rulebase/security/rules/entry', 'security rules'),
    ('max-nat-policy-rule', './/rulebase/nat/rules/entry', 'NAT rules'), ('max-ssl-policy-rule', './/rulebase/decryption/rules/entry', 'decryption rules'),
    ('max-dos-policy-rule', './/rulebase/dos/rules/entry', 'DoS rules'), ('max-zone', './/vsys/entry/zone/entry', 'zones'),
    ('max-edl-objs', './/external-list/entry', 'external dynamic lists')]


def platform_limits(ctx):
    root = ET.fromstring(ctx.get('platform_xml'))
    lim = {c.tag: int(c.text) for c in root.iterfind('.//limits/*') if (c.text or '').strip().isdigit()}
    cfg = ctx.config()
    rows = []
    for key, xp, label in LIMITS:
        if lim.get(key):
            n = len(cfg.findall(xp))
            rows.append(dict(what=label, count=n, limit=lim[key], pct=round(100 * n / lim[key], 1)))
    if not rows:
        raise NotAvailable('platform limits')
    top = max(rows, key=lambda r: r['pct'])
    o = ctx.options
    st = 'bad' if top['pct'] > o['limit_bad_pct'] else 'warn' if top['pct'] > o['limit_warn_pct'] else 'ok'
    return [result('capacity.platform_limits', 'capacity', 'Configuration size against the model limits', st,
                   f"highest: {top['what']} {top['count']:,} of {top['limit']:,} ({top['pct']} %) · " + ', '.join(f"{r['what']} {r['pct']} %" for r in sorted(rows, key=lambda r: -r['pct'])[1:6]),
                   {'limits': rows})]


CHECKS = [   # (check_id, area, title, function)
    ('system.evidence_window', 'system', 'What history this input covers', evidence_window),
    ('system.master_key', 'system', 'Master key', master_key),
    ('system.processes', 'system', 'Processes running', processes),
    ('system.mgmt_port', 'system', 'Out-of-band management port', mgmt_port),
    ('system.reboots', 'system', 'Restart history', reboots),           # before the drive check: it dates the drive's power counter (1.9.4)
    ('system.disk_health', 'system', 'System drive health', disk_health),
    ('system.disk_space', 'system', 'Disk space', disk_space),
    ('system.ntp', 'system', 'Time synchronisation (NTP)', ntp),
    ('system.dns', 'system', 'Firewall DNS', dns_mgmt),
    ('management.auth_failures', 'management', 'Failed logins', auth_failures),
    ('management.api_keys', 'management', 'API key algorithm', api_keys),   # 1.9.5
    ('cloud.own_tls', 'cloud', 'Own cloud connections intercepted', own_tls),
    ('cloud.url_history', 'cloud', 'URL cloud failures', url_history),
    ('cloud.wildfire_history', 'cloud', 'WildFire failures', wildfire_history),
    ('cloud.dns_security_history', 'cloud', 'DNS Security failures', dns_security_history),
    ('cloud.ml_engines', 'cloud', 'Inline ML engines', ml_engines),
    ('content.activation', 'content', 'Content activation', content_activation),
    ('identity.userid', 'identity', 'User-ID', userid),
    ('counters.all', 'counters', 'Dataplane counters', counters),
    ('policy.rule_hits', 'policy', 'Unused rules', rule_hits),
    ('network.vpn_tunnels', 'network', 'Site-to-site VPN tunnels', vpn_tunnels),   # 1.9.5 - before the best-practice audit (NET-VPN-INBOUND reads it)
    ('capacity.platform_limits', 'capacity', 'Configuration size vs model limits', platform_limits),
    ('capacity.decryption_readiness', 'capacity', 'Decryption readiness and default-route interface use', decryption_readiness),   # 1.9.6
]
LATE_CHECKS = [   # need the results of the main checks (log forwarding)
    ('logging.retention', 'logging', 'Local log retention', retention),
    ('logging.forward_failures', 'logging', 'Log forwarding failures', forward_failures),
]
