"""Offline source for the health engine: a PAN-OS tech support file (.tgz). No access to the firewall is ever needed.

Reads only the members it needs straight from the archive (never extracts to disk), with size and count caps. Returns the same parsed
shapes as the live API source, so the very same checks run; anything the file does not hold raises NotAvailable and the report says
'not available in this source'. v1 (17 Oct 2026): running configuration + the CLI outputs in the support dump; licence files and more
sections follow from the tech-support-file research.
"""
import re
import tarfile
import datetime as dt
import xml.etree.ElementTree as ET

from pan_health import parse
from pan_health.engine import NotAvailable
from pan_health import safety
from pan_health.redaction import redact_text
from pan_health.ingest import InputMasker

MAX_MEMBER = 120 * 1024 * 1024      # one config / CLI text member
MAX_MEMBERS = 400000                # entries walked in the archive
# research 17 Oct 2026: the CLI dump is tmp/cli/techsupport_<host>_<date>_<time>.txt;
# each section starts with a '> command' line (older dumps: '=== show ... ==='); '> set system setting target-dp sXdpY' switches the
# dataplane the next sections describe.
CLI_HINT = re.compile(r'(^|/)tmp/cli/.*\.txt$|techsupport_.*\.txt$', re.I)
PROMPT = re.compile(r'^(?:[\w.@()-]+)?>\s*([a-z][a-z-]*(?:\s[^\n]{0,200}?)?)\s*$', re.I)
BANNER = re.compile(r'^\s*[-=*#]{3,}\s*((?:show|request)\s[^\n]{0,160}?)\s*[-=*#]*\s*$', re.I)   # no nested quantifiers (ReDoS-safe)
MAX_PROMPT_LINE = 240
CONFIG_PREF = ('.merged-running-config.xml', '/saved-configs/running-config.xml')   # Panorama-managed: the merged one is complete
CONFIG_NEVER = ('techsupport-saved-currcfg.xml', '.ha-remote-rc.xml')               # candidate config / a local copy with device fields blanked
EXTRA = ('opt/panrepo/logs/reboot.log', 'var/log/pan/reboot.log', '/rule-hit-count-db.txt', 'localhost.localdomain/platform.xml',   # deep tests (reboots, rule hits, limits)
         'var/log/pan/ikemgr-ng.log')   # 1.9.5: IKE log - with IKE debug on, it names the transform the VPN peer offered (PH-201)
# the firewall's own predefined tree (Palo Alto content, 25 MB on 11.2): only its /predefined/profiles slice is kept - the contents of the
# predefined security profiles ('default' URL filtering ...) that the running configuration names but does not hold (18 Oct 2026)
PREDEFINED = 'tmp/panorama_pushed/predefined.xml'


def split_cli(text):
    """'show ...' prompt or banner lines start a section; returns {command (normalised): output}."""
    out, cmd, buf = {}, None, []
    for line in text.splitlines():
        m = (BANNER.match(line) or PROMPT.match(line)) if len(line) <= MAX_PROMPT_LINE else None
        if m:
            if cmd:
                out.setdefault(cmd, '\n'.join(buf))
            cmd, buf = ' '.join(m.group(1).lower().split()), []
        elif cmd is not None:
            buf.append(line)
    if cmd:
        out.setdefault(cmd, '\n'.join(buf))
    return out


STAMP = re.compile(r'(20\d{2})[-_]?([01]\d)[-_]?([0-3]\d)(?:[-_T ]?([0-2]\d)[-_:]?([0-5]\d))?')


def stamp(name):
    """Date stamp in a file name (techsupport_<host>_20261017_1040.tgz, 2026-10-17 ...) -> datetime or None."""
    for m in STAMP.finditer(name or ''):
        y, mo, da, h, mi = (int(x) if x else 0 for x in m.groups())
        try:
            return dt.datetime(y, mo, da, h, mi)
        except ValueError:
            continue
    return None


def kv(text):
    """'key: value' / 'key : value' lines -> {normalised-key: value} (PAN-OS CLI style)."""
    d = {}
    for line in text.splitlines():
        m = re.match(r'^\s*([A-Za-z][\w ./()?-]{1,60}?)\s*:\s(.*)$', line)
        if m:
            k = re.sub(r'\s+-\s+', '-', m.group(1).strip().lower())
            d.setdefault(re.sub(r'\s+', '-', k), m.group(2).strip())
    return d


def _el(text):
    e = ET.Element('result')
    e.text = text
    return e


class TsfSource:
    kind = 'tech support file'

    def __init__(self, path, masker=None):
        self.path = path
        self.masker = masker or InputMasker()
        self.calls, self.members, self.inventory = [], {}, []
        self.evidence_sources, self._locations = {}, []
        self.predefined_name = ''
        self.predefined_profiles = b''
        self.predefined_categories = b''
        self.budget = safety.Budget()
        with safety.archive(path, self.budget) as (tf, budget):
            for m in safety.members(tf, budget, MAX_MEMBERS):
                if not m.isfile():
                    continue
                safe_name = self.masker.text(m.name)
                self.inventory.append((safe_name, m.size))
                n = m.name.lower()
                if ((n.endswith('running-config.xml') and not n.endswith(CONFIG_NEVER)) or CLI_HINT.search(n) or n.endswith(EXTRA)):
                    raw = safety.read_member(tf, m, budget, MAX_MEMBER)
                    clean = self.masker.bytes(raw, xml=n.endswith('.xml'))
                    budget.retained += max(0, len(clean) - len(raw))
                    if budget.retained > budget.max_retained:
                        raise safety.InputLimit('masked input retained-byte limit exceeded')
                    self.members[safe_name] = clean
                    del raw, clean
                elif n.endswith(PREDEFINED) and not self.predefined_profiles:
                    f = tf.extractfile(m)
                    sections = parse.predefined_sections(
                        f, cap=64 << 20,
                        tags=('profiles', 'pan-url-categories', 'application', 'application-container', 'service')
                    ) if f else {}
                    prof = sections.get('profiles', b'')
                    cats = sections.get('pan-url-categories', b'')
                    self.predefined_profiles = budget.keep(self.masker.xml_bytes(prof)) if prof and len(prof) <= (8 << 20) else b''
                    self.predefined_categories = budget.keep(self.masker.xml_bytes(cats)) if cats and len(cats) <= (8 << 20) else b''
                    cat_parts = [sections[k] for k in ('application', 'application-container', 'service') if sections.get(k)]
                    if cat_parts:
                        from pan_health.app_services import catalogue
                        try:
                            wrapped = b'<predefined>' + b''.join(cat_parts) + b'</predefined>'
                            self._application_catalogue = catalogue(self.masker.tree(safety.xml(wrapped), copy_root=False))
                            self._application_catalogue_path = str(self.path)
                        except (ValueError, ET.ParseError, safety.InputLimit):
                            pass
                    del sections, prof, cats, cat_parts
                    self.predefined_name = safe_name
        self.budget.check()
        self.config_name, self.config_root = self._config()
        self.cli_names = [n for n in self.members if not n.lower().endswith(('.xml',) + EXTRA) and CLI_HINT.search(n.lower())]
        self.sections, self.section_origins = {}, {}
        for n in self.cli_names:
            for k, v in split_cli(self.members[n].decode('utf-8', 'replace')).items():
                if k not in self.sections:
                    self.sections[k] = v
                    self.section_origins[k] = n

    def _config(self):
        def rank(n):
            low = n.lower()
            return next((i for i, p in enumerate(CONFIG_PREF) if low.endswith(p)), len(CONFIG_PREF)), len(n)
        cands = sorted((n for n in self.members if n.lower().endswith('running-config.xml')), key=rank)
        for n in cands:
            try:
                return n, safety.xml(self.members[n])
            except ET.ParseError:
                continue
        return '', None

    def application_defaults(self, path, wanted):
        return {name: ports for name, ports in self.application_catalogue(path)['applications'].items() if name in wanted}

    def application_catalogue(self, path):
        """Read this TSF's bounded, masked definitions once for policy and traffic checks."""
        if getattr(self, '_application_catalogue_path', None) == str(path):
            return self._application_catalogue
        from pan_health.app_services import catalogue
        value = dict(applications={}, containers={}, services={})
        with safety.archive(path) as (tf, budget):
            for member in safety.members(tf, budget, MAX_MEMBERS):
                if member.isfile() and member.name.lower().endswith(PREDEFINED):
                    root = self.masker.tree(safety.xml(safety.read_member(tf, member, budget, 64 * 1024 * 1024)), copy_root=False)
                    value = catalogue(root)
                    break
        self._application_catalogue_path, self._application_catalogue = str(path), value
        return value

    def section(self, *names):
        for want in names:
            if want in self.sections:          # exact command first ('show counter global' before '... filter delta yes')
                self._locations.append({'member':self.section_origins.get(want), 'command':want})
                return self.sections[want]
            for k, v in self.sections.items():
                if k.startswith(want + ' '):
                    self._locations.append({'member':self.section_origins.get(k), 'command':k})
                    return v
        raise NotAvailable(names[0])

    def member(self, suffix):
        n = next((n for n in self.members if n.endswith(suffix)), None)
        if n is None:
            raise NotAvailable(suffix.rsplit('/', 1)[-1])
        self._locations.append({'member':n})
        return self.members[n].decode('utf-8', 'replace')

    def generated_at(self):
        """(datetime, basis) of when the tech support file was made, or (None, '')."""
        try:
            t = kv(self.section('show system info')).get('time')
            if t:
                return parse.fw_now({'time': t}), 'firewall clock in the file (show system info)'
        except NotAvailable:
            pass
        for n in self.cli_names:
            ts = stamp(n)
            if ts:
                return ts, f'date stamp of {n.rsplit("/", 1)[-1]}'
        return None, ''

    def describe(self):
        return dict(members=len(self.inventory), unpacked_size=sum(s for _, s in self.inventory), config=self.config_name,
                    cli_files=self.cli_names[:20], cli_sections=sorted(self.sections)[:600], cli_section_count=len(self.sections), processing=self.budget.describe(), credential_masking=self.masker.describe())

    def evidence(self, name, tables=()):
        locations = ([{'member':self.config_name}] if name == 'config' else
                     [{'member':self.predefined_name, 'slice':'predefined/application, application-container, service'}] if name == 'application_catalogue' else
                     [{'member':self.predefined_name, 'slice':'predefined/profiles'}] if name in ('predefined_url', 'predefined_security_profiles') else
                     [{'member':self.predefined_name, 'slice':'predefined/pan-url-categories'}] if name == 'predefined_url_categories' else
                     self.evidence_sources.get(name, []))
        return {'source':self.kind, 'key':name, 'locations':locations}

    def get(self, name):
        self._locations = []
        try:
            return self._get(name)
        finally:
            self.evidence_sources[name] = list(self._locations)

    def _get(self, name):
        if name == 'application_catalogue':
            try:
                return self.application_catalogue(self.path)
            except (ValueError, ET.ParseError, safety.InputLimit):
                raise NotAvailable('captured application port definitions') from None
        if name == 'ha':
            text = self.section('show high-availability state')
            enabled = re.search(r'(?im)^\s*(?:HA\s+)?Enabled:\s*(yes|no)', text)
            if enabled and enabled.group(1).lower() == 'no':
                return {'enabled': 'no', 'state': '', 'basis': 'TSF show high-availability state'}
            local = re.search(r'(?ims)^\s*Local Information:\s*$(.*?)(?=^\s*(?:Peer|Remote) Information:|\Z)', text)
            state = re.search(r'(?im)^\s*State:\s*(\S+)', local.group(1)) if local else None
            if not state:
                raise NotAvailable('ha')
            return {'enabled': enabled.group(1).lower() if enabled else 'yes', 'state': state.group(1).lower(), 'basis': 'TSF show high-availability state'}
        if name == 'system':
            d = kv(self.section('show system info'))
            if not d.get('hostname'):
                raise NotAvailable('system')
            return d
        if name == 'licences':
            return self._licences(self.section('request license info', 'show license info', 'show license'))
        if name == 'ctd':
            return parse.ctd_clients(_el(self.section('show ctd-agent status security-client', 'show ctd-agent status')))
        if name == 'ip_defense':
            return kv(self.section('show ip-defense status'))
        if name == 'wildfire':
            return parse.wildfire_status(_el(self.section('show wildfire status')))
        if name == 'logging':
            return parse.logging_status(_el(self.section('show logging-status')))
        if name == 'url_cloud':
            return kv(self.section('show url-cloud status'))
        if name == 'syslog':
            return parse.parse_syslog(self.member('tmp/cli/logs/show_log_system.txt'))
        if name == 'counters':
            return parse.parse_counters_text(self.section('show counter global'))
        if name == 'vpn_flow':   # 1.9.5: IPsec tunnel state when the file was made (PH-202)
            return parse.vpn_flow(self.section('show vpn flow'))
        if name == 'wildfire_stats':   # 1.9.5: WildFire forwarding counters since the last restart (PH-206)
            d = parse.wildfire_stats(self.section('show wildfire statistics'))
            if not d['present']:
                raise NotAvailable(name)
            return d
        if name in ('routes', 'iface_hw', 'iface_counters', 'session_info', 'ssl_setting'):   # 1.9.6: decryption readiness, internet link use (PH-111 / PH-210)
            cmd, fn = {'routes': ('show routing route', parse.default_routes), 'iface_hw': ('show interface all', parse.iface_speeds),
                       'iface_counters': ('show counter interface all', parse.iface_counters), 'session_info': ('show session info', parse.session_info),
                       'ssl_setting': ('show system setting ssl-decrypt setting', parse.ssl_setting)}[name]
            return fn(self.section(cmd))
        if name in ('rm_hour', 'rm_day'):
            return parse.resource_monitor(self.section('show running resource-monitor'), name[3:])
        if name == 'ike_log':
            return self.member('var/log/pan/ikemgr-ng.log')
        if name == 'masterkey':
            return parse.parse_masterkey(self.section('show system masterkey-properties'))
        if name in ('sw_status', 'disk_space', 'logdb_quota', 'mlav', 'dns_mgmt', 'smart'):
            return self.section({'sw_status': 'show system software status', 'disk_space': 'show system disk-space', 'logdb_quota': 'show system logdb-quota',
                                 'mlav': 'show mlav cloud-status', 'dns_mgmt': 'show dns-proxy statistics mgmt-obj',
                                 'smart': 'debug system disk-smart-info disk-1'}[name])
        if name == 'mgmt_if':
            m = re.search(r'Runtime link speed/duplex/state:\s*\S*?/\S*?/(\w+)', self.section('show interface management'))
            return {'state': m.group(1) if m else ''}
        if name == 'ip_user_count':
            m = re.search(r'Total:\s*(\d+)', self.section('show user ip-user-mapping all option count'))
            if not m:
                raise NotAvailable(name)
            return int(m.group(1))
        if name == 'arp_count':
            m = re.search(r'total ARP entries in table\s*:\s*(\d+)', self.section('show arp all'))
            if not m:
                raise NotAvailable(name)
            return int(m.group(1))
        if name == 'reboot_log':
            for suffix in ('opt/panrepo/logs/reboot.log', 'var/log/pan/reboot.log'):   # 11.2+ keeps it across upgrades; older: var/log/pan
                try:
                    return self.member(suffix)
                except NotAvailable:
                    continue
            raise NotAvailable(name)
        if name in ('reboot_log', 'rule_hits', 'platform_xml'):
            return self.member({'reboot_log': 'opt/panrepo/logs/reboot.log', 'rule_hits': '/rule-hit-count-db.txt',
                                'platform_xml': 'localhost.localdomain/platform.xml'}[name])
        if name == 'jobs':
            rows=[];found=False
            for commands in [('show jobs all','show jobs processed'),('show jobs pending',)]:
                try:
                    batch=self._jobs(self.section(*commands));found=True
                    rows.extend(dict(j,source_command=commands[0]) for j in batch)
                except NotAvailable:
                    continue
            if not found:raise NotAvailable('jobs: no recognized processed/pending job output')
            return rows
        if name == 'predefined_security_profiles':
            if not self.predefined_profiles:
                raise NotAvailable('predefined.xml profiles')
            try:
                root = safety.xml(self.predefined_profiles)
            except ET.ParseError as exc:
                raise NotAvailable('predefined.xml profiles') from exc
            profiles = root if root.tag == 'profiles' else root.find('profiles')
            if profiles is None:
                raise NotAvailable('predefined.xml profiles')
            return {kind.tag: {e.get('name'): e for e in kind.findall('entry')} for kind in profiles}
        if name == 'predefined_url_categories':
            try:
                value = parse.predefined_url_categories(safety.xml(self.predefined_categories)) if self.predefined_categories else None
            except ET.ParseError:
                value = None
            if not value:
                raise NotAvailable('captured URL-category catalogue')
            return value
        if name == 'predefined_url':
            try:
                d = parse.predefined_url(safety.xml(self.predefined_profiles)) if self.predefined_profiles else {}
            except ET.ParseError:
                d = {}
            if not d:
                raise NotAvailable('predefined.xml')
            return d
        if name == 'logging_service':
            text = self.section('request logging-service-forwarding status')
            d = kv(text)
            if not d:
                raise NotAvailable(name)
            cust = kv(text.split('Customer file information', 1)[1].split('\n\n\n', 1)[0]) if 'Customer file information' in text else {}
            return dict(licensed=d.get('logging-service-licensed', ''), enabled=d.get('logging-service-forwarding-enabled', ''),
                        region=cust.get('region', ''), customer_status=cust.get('status', ''), customer_info=redact_text(cust.get('info', ''))[:160])
        if name == 'device_cert':
            d = kv(self.section('show device-certificate status'))
            for a, b in (('last-fetched-timestamp', 'timestamp'), ('last-fetched-status', 'last_fetch_status')):
                if a in d:
                    d.setdefault(b, d[a])
            for a, b in (('not-valid-after', 'not_valid_after'), ('not-valid-before', 'not_valid_before')):
                if a in d:
                    d.setdefault(b, d[a])
            v = d.get('validity') or d.get('current-device-certificate-status') or d.get('status', '')
            d['validity'] = 'Valid' if 'valid' in v.lower() and 'invalid' not in v.lower() else v
            return d
        raise NotAvailable(name)

    JOB = re.compile(r'^\s*(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)\s+(\S+)\s+(\d+)\s+(?:\d+\s+)?([A-Za-z][\w-]*)\s+([A-Z]{3,4})(?:\s+([A-Z]{2,4}))?\s*(\S*)\s*$')

    @classmethod
    def _jobs(cls, text):
        """'show jobs processed' table -> the live parser's shape (tenq, id, type, status, result, details)."""
        out = []
        for line in text.splitlines():
            m = cls.JOB.match(line)
            if m:
                out.append(dict(tenq=m.group(1), tdeq=m.group(2), id=m.group(3), type=m.group(4), status=m.group(5), result=m.group(6),
                                tfin=m.group(7), details=[]))
        if not out and (re.search(r'^\s*\d{4}/\d\d/\d\d',text,re.M) or not re.search(r'(?i)no (?:pending |processed )?jobs|Enqueued\s+Dequeue|Job\s*ID.*(?:Type|Status)',text)):
            raise NotAvailable('jobs')
        return out

    @staticmethod
    def _licences(text):
        out, cur = [], {}
        for line in text.splitlines():
            m = re.match(r'^\s*(Feature|Description|Serial|Issued|Expires|Expired\??|Type|License-type|Licence-type|Base license|Log Storage TB|SKU|Tokens|DeploymentType|Deployment[- ]Type|Authcode|Auth-code)\s*:\s*(.*)$', line, re.I)
            if not m:
                continue
            k, v = m.group(1).lower().rstrip('?').replace('auth-code', 'authcode').replace(' ', '_'), m.group(2).strip()
            if k in ('deploymenttype', 'deployment-type'):
                k = 'deployment_type'
            if k == 'feature' and cur:
                out.append(cur)
                cur = {}
            cur['expired' if k == 'expired' else k] = v
        if cur:
            out.append(cur)
        for d in out:
            d.pop('authcode', None)      # an auth code is a secret: never kept
            try:
                d['expires_date'] = dt.datetime.strptime(d.get('expires', ''), '%B %d, %Y').date().isoformat()
            except ValueError:
                d['expires_date'] = ''
        if not out:
            raise NotAvailable('licences')
        return out

    def config(self):
        if self.config_root is None:
            raise NotAvailable('config')
        return self.config_root
