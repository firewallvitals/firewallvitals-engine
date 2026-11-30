"""Runs the registered checks against one firewall. Data is fetched once per run and shared by the checks; a host platform may
supply data it already holds (provided=...) so the firewall is asked less often."""
import copy
import datetime as dt
import json
import hashlib
import uuid

from . import parse, registry
from .redaction import redact, redact_text
from .version import __version__

SHOW = {
    'system': ('<show><system><info></info></system></show>', parse.system_info),
    'ctd': ('<show><ctd-agent><status><security-client></security-client></status></ctd-agent></show>', parse.ctd_clients),
    'wildfire': ('<show><wildfire><status></status></wildfire></show>', parse.wildfire_status),
    'url_cloud': ('<show><url-cloud><status></status></url-cloud></show>', parse.url_cloud),
    'logging': ('<show><logging-status></logging-status></show>', parse.logging_status),
    'device_cert': ('<show><device-certificate><status></status></device-certificate></show>', parse.device_certificate),
    # deep tests (deep.py) - every command is a read-only show; output formats checked on a PA-5420 (11.2.16) on 17 Oct 2026
    'masterkey': ('<show><system><masterkey-properties></masterkey-properties></system></show>', parse.parse_masterkey),
    'sw_status': ('<show><system><software><status></status></software></system></show>', parse._text),
    'mgmt_if': ('<show><interface>management</interface></show>', lambda r: {'state': r.findtext('.//info/state') or '' if r is not None else ''}),
    'disk_space': ('<show><system><disk-space></disk-space></system></show>', parse._text),
    'logdb_quota': ('<show><system><logdb-quota></logdb-quota></system></show>', parse._text),
    'mlav': ('<show><mlav><cloud-status></cloud-status></mlav></show>', parse._text),
    'ip_user_count': ('<show><user><ip-user-mapping><all><option>count</option></all></ip-user-mapping></user></show>', lambda r: int(r.findtext('.//count') or 0)),
    'arp_count': ("<show><arp><entry name='all'/></arp></show>", lambda r: int(r.findtext('.//total') or 0)),
    'dns_mgmt': ('<show><dns-proxy><statistics><mgmt-obj></mgmt-obj></statistics></dns-proxy></show>', parse._text),
    'counters': ('<show><counter><global></global></counter></show>', parse.parse_counters_xml),
    'jobs': ('<show><jobs><all></all></jobs></show>', parse.jobs),
    'licences': ('<request><license><info></info></license></request>', parse.licences),
    'ha': ('<show><high-availability><state></state></high-availability></show>', parse.ha_state),
    # Palo Alto's predefined URL profile(s) - contents come with content updates, not in the configuration (best practice, 18 Oct 2026)
    'predefined_url': ('<show><predefined><xpath>/predefined/profiles/url-filtering</xpath></predefined></show>', parse.predefined_url),
    # 1.9.5: site-to-site tunnel state (PH-202) and WildFire forwarding counters (PH-206) - read-only shows, formats checked on a PA-5420 (11.2) on 19 Oct 2026
    'vpn_flow': ('<show><vpn><flow></flow></vpn></show>', parse.vpn_flow),
    'wildfire_stats': ('<show><wildfire><statistics></statistics></wildfire></show>', parse.wildfire_stats),
    # 1.9.6: decryption readiness and internet link use (PH-111 / PH-210) - read-only shows, formats checked on a PA-5420 (11.2.16) on 19 Oct 2026
    'routes': ('<show><routing><route><destination>0.0.0.0/0</destination></route></routing></show>', parse.default_routes),
    'iface_hw': ('<show><interface>all</interface></show>', parse.iface_speeds),
    'iface_counters': ('<show><counter><interface>all</interface></counter></show>', parse.iface_counters),
    'session_info': ('<show><session><info></info></session></show>', parse.session_info),
    'rm_hour': ('<show><running><resource-monitor><hour><last>24</last></hour></resource-monitor></running></show>', lambda r: parse.resource_monitor(r, 'hour')),
    'rm_day': ('<show><running><resource-monitor><day><last>7</last></day></resource-monitor></running></show>', lambda r: parse.resource_monitor(r, 'day')),
    'ssl_setting': ('<show><system><setting><ssl-decrypt><setting></setting></ssl-decrypt></setting></system></show>', parse.ssl_setting),
}
DEFAULTS = {
    'startup_grace_min': 30,          # cloud clients may need a while after a restart before they connect
    'content_age_h': {'threats': (9 * 24, 16 * 24), 'antivirus': (48, 96), 'wildfire': (3, 24), 'url': (24, 72),
                      'device_dictionary': (45 * 24, 90 * 24)},
    'cert_warn_days': 15, 'cert_bad_days': 7,   # the firewall reinstalls its device certificate by itself 15 days before expiry (Palo Alto docs):
                                                # warn once that point has passed without a renewal; FAILED a week before expiry (1.9.5)
    'config_cert_warn_days': 60,      # certificates in the configuration are renewed by hand - warn with time to act (1.9.0)
    'licence_warn_days': 60, 'licence_bad_days': 14,
    'own_traffic_hours': 24,
    'job_window_h': 24,
    'sd_unknown_warn_pct': 5, 'sd_unknown_bad_pct': 15,   # stats dump: share of traffic App-ID could not identify
    # deep tests (deep.py) - research proposals, owner to confirm (INT-0022); override per site with options=
    'masterkey_warn_days': 90, 'masterkey_bad_days': 30,
    'disk_warn_pct': 85, 'disk_bad_pct': 95, 'panrepo_warn_gb': 3, 'unsafe_shutdown_ratio_warn': 0.5,
    'retention_warn_days': 7, 'retention_fail_days': 30,
    'userid_coverage_warn_pct': 20, 'userid_coverage_fail_pct': 5,
    'auth_fail_warn_per_day': 20, 'auth_fail_bad_per_day': 500,
    'probes_warn_per_day': 100, 'probes_bad_per_day': 10000,
    'dot1q_warn_per_day': 1000, 'dot1q_bad_per_day': 1000000,
    'non_syn_warn_pct': 0.1, 'non_syn_bad_pct': 1.0, 'tcp_ooo_warn_pct': 0.01, 'tcp_ooo_bad_pct': 0.1,
    'arp_err_warn_per_day': 1000, 'arp_err_bad_per_day': 100000,
    'dns_loss_warn_pct': 0.5, 'dns_loss_bad_pct': 2.0,
    'zero_hit_min_age_days': 30, 'stale_rule_days': 90,
    'limit_warn_pct': 70, 'limit_bad_pct': 90, 'history_min_bad': 5,
    # working time on the firewall's own clock (a tech support file: the time it was made) - User-ID coverage depends on who is logged in,
    # so it is judged only then (18 Oct 2026: 1 % on a Sunday afternoon was FAILED); neutral default Mon-Fri 07-18 - set per site, weekdays 0 = Monday
    'work_days': (0, 1, 2, 3, 4), 'work_hours': (7, 18),
    # Timeline correlation only. A missing shutdown or preceding cloud failure never proves power loss or an upstream/UPS cause.
    'boot_minutes': 10, 'upstream_lead_minutes': 10, 'upstream_quiet_minutes': 30, 'upstream_max_lead_minutes': 360,
    # new denies (1.7.3): a (source, App-ID) pair first denied by a catch-all rule in the last 24 h, at least this often
    'new_deny_min': 20,
    'new_deny_quiet_hours': 6,   # a new deny not seen for this long is one burst (INFO), not an ongoing problem (1.7.4)
    # site-to-site VPN (1.9.5): a tunnel is DOWN only while negotiations keep failing since its last start within this window; an up tunnel
    # with at least vpn_flap_min failures in the window is a WARNING (it keeps renegotiating)
    'vpn_fail_recent_h': 24, 'vpn_flap_min': 3,
    # counters near a line (1.9.5, PH-207): a steady rate within this share of a warn / bad line is named 'at the threshold' (it can flip
    # between WARNING and FAILED from one run to the next with nothing changed)
    'threshold_margin_pct': 5,
    # decryption readiness (1.9.6, PH-111 / PH-210): WARNING when the busiest hour (or day) of the dataplane, averaged over the cores that carry
    # traffic, reaches dp_busy_warn_pct, or the internet link's average since the restart reaches link_busy_warn_pct of its rate;
    # link_rate_mbps = the contracted rate the owner gives (a number, or {interface: Mbit/s}; '*' = any) - port speed otherwise
    'dp_busy_warn_pct': 60, 'link_busy_warn_pct': 50, 'link_rate_mbps': None,
}
RANK = {'bad': 0, 'warn': 1, 'review': 2, 'unknown': 3, 'unlicensed': 4, 'ok': 5, 'info': 6}   # review = an owner decision (1.7.4); unlicensed = NOT LICENSED (1.8.0)


def worst(results):
    st = [r['status'] for r in results if r['status'] in ('bad', 'warn', 'review', 'unknown', 'ok')]
    return min(st, key=RANK.get) if st else 'info'


class NotAvailable(LookupError):
    """The source does not hold this data (for example live cloud-connection state in a saved configuration)."""


class ConfigSource:
    """Offline: a saved configuration export only (no API). Config-based checks run; live-state checks report 'not available'."""
    kind = 'saved configuration'

    def __init__(self, config_root, masker=None):
        from .ingest import InputMasker
        self.masker = masker or InputMasker()
        self.root, self.calls = self.masker.tree(config_root), []

    def describe(self):
        return {'credential_masking': self.masker.describe()}

    def get(self, name):
        if name == 'system':
            return {'hostname': self.root.findtext('.//deviceconfig/system/hostname') or ''}
        raise NotAvailable(name)

    def config(self):
        return self.root


class LiveSource:
    """Data from a running firewall over the read-only XML API. Every source returns the same parsed shapes (SHOW parsers), so a
    tech support file or any later source runs the very same checks."""
    kind = 'live API'

    def __init__(self, client):
        self.client = client
        self.calls = client.calls

    def get(self, name):
        if name == 'mgmt_tls_cert' and hasattr(self.client, 'tls_certificate'):   # 1.9.0: the web interface certificate (TLS handshake)
            try:
                return self.client.tls_certificate()
            except Exception as e:   # noqa: BLE001
                raise NotAvailable(name) from e
        if name not in SHOW:            # e.g. the system log or SMART data: the host platform supplies it (provided=) or the test is NOT TESTED
            raise NotAvailable(name)
        cmd, parser = SHOW[name]
        return parser(self.client.op(cmd, name))

    def config(self):
        return self.client.export_config()


class Context:
    def __init__(self, source, config_xml=None, provided=None, options=None, own_denied=None):
        self.source, self._config, self.own_denied = source, config_xml, own_denied
        self.provided = provided or {}
        self.options = {**DEFAULTS, **(options or {})}
        self._cache = {}
        self._capture_cache = (None, None)
        self.reads = set()
        self.unavailable = set()

    def get(self, name):
        self.reads.add(name)
        if name in self.provided:
            return self.provided[name]
        if name not in self._cache:
            try:
                self._cache[name] = self.source.get(name)
            except NotAvailable:
                self.unavailable.add(name)
                raise
        return self._cache[name]

    def config(self):
        self.reads.add('config')
        if 'config' not in self._cache:
            c = self._config
            try:
                self._cache['config'] = c() if callable(c) else c if c is not None else self.source.config()
            except NotAvailable:
                self.unavailable.add('config')
                raise
        return self._cache['config']

    def provenance(self, row):
        evidence = row.get('evidence') or {}
        tables = [evidence['table']] if evidence.get('table') else evidence.get('tables') if isinstance(evidence.get('tables'), list) else []
        sources = []
        observed_keys = (evidence.get('observed') or {}).get('source_keys')
        supporting_keys = {'bestpractice.MGT-PERMITTED-IP': {'mgmt_if'},
                           'bestpractice.MGT-PERMITTED-BREADTH': {'auth_events','syslog'},
                           'bestpractice.MGT-DYNAMIC-UPDATES': {'licences'}}.get(row.get('base_check_id',row['check_id']),set())
        keys = self.reads.intersection(set(observed_keys)|supporting_keys) if observed_keys else self.reads
        for key in sorted(keys):
            if key in self.unavailable:
                sources.append({'source':getattr(self.source, 'kind', 'source'), 'key':key, 'availability':'unavailable'})
            elif key in self.provided:
                sources.append({'source':'provided parsed evidence', 'key':key})
            elif hasattr(self.source, 'evidence'):
                sources.append(self.source.evidence(key, tables))
            else:
                sources.append({'source':getattr(self.source, 'kind', 'source'), 'key':key})
        system = self.provided.get('system') or self._cache.get('system') or {}
        sys_time = system.get('time')
        if self._capture_cache[0] == sys_time:
            capture = self._capture_cache[1]
        else:
            capture = parse.fw_now(system, required=False)
            self._capture_cache = (sys_time, capture)
        base=row.get('base_check_id',row['check_id']).split('@@')[0]
        family='administrator' if base.startswith(('bestpractice.MGT-ADMIN','bestpractice.MGT-PASSWORD','bestpractice.MGT-IFACE')) else 'time' if base in ('system.ntp','bestpractice.MGT-NTP') else 'content' if base.startswith('content.') or base=='bestpractice.MGT-DYNAMIC-UPDATES' else 'logging' if base.startswith('logging.') or base=='bestpractice.POL-LOGGING' else 'profiles' if base.startswith(('profiles.','bestpractice.PRF-','bestpractice.POL-PROFILES')) else None
        contract=dict(revision='2026-10-21-functional22',family=family,field_states=['explicit','absent','empty','invalid'],default_policy='Only derive defaults under a verified release/mode/configuration-type context.',authority='Captured source fields and named baseline; schema syntax is not enforcement evidence.') if family else None
        anchors={'system.ntp':[20635,20649],'bestpractice.MGT-NTP':[20635,20649],'content.wildfire':[21510,21516],'bestpractice.MGT-DYNAMIC-UPDATES':[21510,21516],'bestpractice.POL-LOGGING':[54193,54193]}
        if contract and base in anchors:
            contract['schema_reference']=dict(release='PA-5400 11.2.15',file='mgmt/factory/schema.xml',sha256='7c6e7bf8c50eb7da0f571ebd558922fe41fd5bfd5621ac66eebfc82e236d3b89',lines=anchors[base],applicability='Located branch reference only; not materialized as a universal default or runtime result.')
        return {'rule':row['check_id'], 'engine':__version__, 'sources':sources,
                **({'evidence_contract':contract} if contract else {}),
                'captured_at':capture.isoformat(sep=' ') if capture else None,
                'scope_basis':'reported device/vsys scopes; operational records retain their source scope',
                'interpretation':'assertion bounded by the named rule; no whole-feature enforcement attestation'}

    def try_get(self, name, default=None):
        try:
            return self.get(name)
        except Exception:   # noqa: BLE001 - optional evidence; a check that needs it calls get() and reports itself
            return default


def result(check_id, area, title, status, summary, evidence=None, fix='', advice=None):
    """advice: fix guidance specific to this finding (real rule / group / profile names: steps, cli, verify); the general explanation
    and advice per check live in advice.json (registry.advice) and are merged by whoever renders the result."""
    r = dict(check_id=check_id, area=area, title=title, status=status, summary=summary, evidence=evidence or {}, fix=fix)
    if advice:
        r['advice'] = advice
    return r


def coverage(results):
    """Coverage of reported controls, not comprehensive firewall coverage."""
    aggregates = {'bestpractice.score', 'bestpractice.adoption', 'licences.benchmark'}
    rows = [r for r in results if r.get('base_check_id', r['check_id']).split('@@')[0] not in aggregates]
    counts = {s: sum(r['status'] == s for r in rows) for s in ('ok', 'bad', 'warn', 'review', 'unknown', 'info', 'unlicensed')}
    tested = sum(counts[s] for s in ('ok', 'bad', 'warn'))
    applicable = tested + counts['unknown'] + counts['review']
    return dict(reported=len(rows), tested=tested, untested=counts['unknown'], review=counts['review'],
                informational=counts['info'], not_licensed=counts['unlicensed'], applicable=applicable,
                tested_pct=round(100 * tested / applicable) if applicable else None,
                complete=bool(applicable) and not counts['unknown'] and not counts['review'], comprehensive=False)


def _run_single(source, config_xml=None, provided=None, options=None, own_denied=None, extra_checks=(), only=None, best_practice=True, checks=None):
    """source: a Client (live API) or any object with get(name) / config() / calls. -> (results, meta).
    extra_checks: [(check_id, area, title, fn(ctx) -> [result])] added by a host platform."""
    from .checks import BP_CHECKS, CHECKS, gate
    if not hasattr(source, 'get'):
        source = LiveSource(source)
    ctx = Context(source, config_xml, provided, options, own_denied)
    out = ctx.results = []
    try:
        scope_config = ctx.config()
    except NotAvailable:
        scope_config = None
    version_scope = registry.assessment_version_scope(ctx.try_get('system', {}) or {}, scope_config)
    todo = list(checks) if checks is not None else list(CHECKS) + (list(BP_CHECKS) if best_practice else [])   # checks=: exactly these (e.g. a stats dump)
    if not version_scope['allowed']:
        from .checks import version_support
        todo = [('system.version_support', 'system', 'PAN-OS assessment range', version_support)]
        extra_checks = ()
        only = None
    for check_id, area, title, fn in todo + list(extra_checks):
        if only and area not in only:
            continue
        ctx.reads = set()
        first = len(out)
        try:
            out += gate(fn(ctx), ctx)   # tests the firewall holds no licence for -> NOT LICENSED (licences.json gates, 1.8.0)
        except NotAvailable as e:
            out.append(result(check_id, area, title, 'unknown', f'not available in this source ({getattr(source, "kind", "source")}: no {e})'))
        except Exception as e:   # noqa: BLE001 - one failing check never stops the others
            out.append(result(check_id, area, title, 'unknown', f'check could not run: {redact_text(str(e))[:240]}'))
        for row in out[first:]:
            row.setdefault('evidence', {})['provenance'] = ctx.provenance(row)
    for row in out:
        if row['status'] == 'info' and row['summary'].lower().startswith(('not available', 'not checked', 'not tested')):
            row['status'] = 'unknown'
    system = ctx.try_get('system', {}) or {}
    fw_time = parse.fw_now(system, required=False)
    cov = coverage(out)
    meta = dict(run_id=uuid.uuid4().hex[:12], package_version=__version__, firewall=system.get('hostname', ''),
                model=system.get('model', ''), serial=system.get('serial', ''), sw_version=system.get('sw-version', ''),
                firewall_time=(str(fw_time) if fw_time else None),
                analysis_time=dt.datetime.now(dt.timezone.utc).isoformat(), capture_time_basis='show system info/time' if fw_time else 'unavailable', overall=worst(out), source=getattr(source, 'kind', 'custom'),
                api_calls=len(source.calls), api_failures=sum(1 for c in source.calls if c['status'] != 'ok'),
                coverage=cov, assessment_complete=cov['complete'], assessment_kind='point-in-time snapshot',
                version_scope=version_scope, health_checks_run=version_scope['allowed'])
    return out, meta


class _SharedSource:
    def __init__(self, source):
        self.source, self.calls = source, source.calls
        self.kind = getattr(source, 'kind', 'custom')
        self.cache, self.errors = {}, {}
        self.blocked = set()
        self.copy_on_read = True

    def get(self, name):
        if name in self.blocked:
            raise NotAvailable(name + ' (virtual-system attribution is unavailable)')
        if name in self.errors:
            raise self.errors[name]
        if name not in self.cache:
            try:
                self.cache[name] = self.source.get(name)
            except Exception as exc:
                self.errors[name] = exc
                raise
        return copy.deepcopy(self.cache[name]) if self.copy_on_read else self.cache[name]

    def evidence(self, name, tables=()):
        if hasattr(self.source, 'evidence'):
            return self.source.evidence(name, tables)
        return {'source':self.kind, 'key':name}

    def config(self):
        return self.source.config()


def _assess(source, config_xml=None, provided=None, options=None, own_denied=None, extra_checks=(), only=None, best_practice=True, checks=None):
    """Assess every explicit device/vsys without flattening objects across scopes.

    Device operational data is shared; identical findings are coalesced. Policy
    layouts whose effective scope is unknown yield an explicit untested result.
    """
    from . import scope
    source = source if hasattr(source, 'get') else LiveSource(source)
    shared = _SharedSource(source)
    try:
        root = config_xml() if callable(config_xml) else config_xml
        if root is None:
            root = source.config()
    except NotAvailable:
        return _run_single(shared, provided=provided, options=options, own_denied=own_denied,
                           extra_checks=extra_checks, only=only, best_practice=best_practice, checks=checks)
    probe = Context(shared, root, provided, options, own_denied)
    if not registry.assessment_version_scope(probe.try_get('system', {}) or {}, root)['allowed']:
        rows, meta = _run_single(shared, config_xml=root, provided=provided, options=options)
        meta['assessed_scopes'] = []
        return rows, meta
    try:
        found = scope.scopes(root)
    except scope.UnsupportedScope as exc:
        reason = str(exc)
        rows, meta = _run_single(shared, config_xml=root, provided=provided, options=options, checks=[],
                                 extra_checks=[('input.scope', 'system', 'Assessment scope',
                                                lambda ctx: [result('input.scope', 'system', 'Assessment scope', 'unknown', reason)])])
        meta.update(assessed_scopes=[], unsupported_scope=reason, assessment_complete=False)
        return rows, meta
    if len(found) == 1:
        shared.copy_on_read = False
        rows, meta = _run_single(shared, config_xml=scope.select(root, *found[0]), provided=provided, options=options, own_denied=own_denied,
                                 extra_checks=extra_checks, only=only, best_practice=best_practice, checks=checks)
        meta['assessed_scopes'] = [dict(device=found[0][0], vsys=found[0][1])]
        return rows, meta
    groups, scores = {}, []
    shared.blocked = {'rule_hits', 'traffic_summary', 'inbound_usage', 'url_usage', 'ip_user_count', 'arp_count'}
    scoped_provided = {k: v for k, v in (provided or {}).items() if k not in shared.blocked}
    for device, vsys in found:
        label = device + '/' + vsys
        rows, meta = _run_single(shared, config_xml=scope.select(root, device, vsys), provided=copy.deepcopy(scoped_provided),
                                 options=options, own_denied=None, extra_checks=extra_checks, only=only,
                                 best_practice=best_practice, checks=checks)
        for row in rows:
            if row['check_id'] == 'bestpractice.score':
                scores.append(dict(scope=label, **row['evidence']))
                continue
            fingerprint = (row['check_id'], json.dumps(row, sort_keys=True, default=str))
            if fingerprint not in groups:
                groups[fingerprint] = {**row, 'scopes': []}
            groups[fingerprint]['scopes'].append(label)
    out = list(groups.values())
    by_id = {}
    for row in out:
        by_id[row['check_id']] = by_id.get(row['check_id'], 0) + 1
    for row in out:
        if by_id[row['check_id']] > 1:
            row['base_check_id'] = row['check_id']
            row['check_id'] += '@@' + hashlib.sha256('|'.join(row['scopes']).encode()).hexdigest()[:12]
            row['title'] = '[' + ', '.join(row['scopes'])[:256] + '] ' + row['title']
    if scores:
        out.insert(0, result('bestpractice.score', 'best-practice', 'Assessed-control scores by virtual system', 'info',
                             '; '.join(f"{s['scope']}: "+(f"{s['score']} %" if s.get('score') is not None else 'No scored evidence') for s in scores), {'score': None, 'per_scope': scores}))
    out.append(result('input.operational_scope', 'system', 'Virtual-system operational evidence', 'unknown',
                      'Configuration is assessed per virtual system; traffic, rule-hit and User-ID aggregates without virtual-system attribution are not assessed',
                      {'excluded_unscoped_inputs': sorted(shared.blocked)}))
    cov = coverage(out)
    meta.update(run_id=uuid.uuid4().hex[:12], overall=worst(out), coverage=cov, assessment_complete=cov['complete'],
                assessed_scopes=[dict(device=d, vsys=v) for d, v in found],
                api_calls=len(shared.calls), api_failures=sum(c['status'] != 'ok' for c in shared.calls),
                operational_scope='device-wide operational evidence; configuration evaluated per virtual system')
    return out, meta


def run(source, config_xml=None, provided=None, options=None, own_denied=None, extra_checks=(), only=None, best_practice=True, checks=None):
    """Evaluate original input, then mask the completed public result copy."""
    rows, meta = _assess(source, config_xml, provided, options, own_denied, extra_checks, only, best_practice, checks)
    return redact(rows), redact(meta)
