"""Fixture cases for the best-practice checks: small synthetic configurations, each with what MUST fire and what MUST stay silent, so a
fixed false positive can never come back unseen (started 18 Oct 2026 with the three accuracy fixes of engine 1.7.0, INT-0020):

  1. PRF-URL-MALICIOUS / -SUSPICIOUS / -UNLISTED on Palo Alto's PREDEFINED URL profile ('default'): its contents are not in the running
     configuration - judged on the source's own copy (live / tech support file) or the carried observations for the content version;
     an unknown predefined profile is NOT TESTED, never 'does not block'.
  2. POL-INBOUND-ANY: sources that are FQDN objects, host objects (customer A's rule 'eduroam in': research-network /32 objects named after FQDNs),
     ranges or groups of those are LISTED sources; 'any', a negated source and objects holding 0.0.0.0/0 are any source.
  3. PRF-DNS-SINKHOLE: DNS Security action 'default' is decided by Palo Alto content - worded 'not set to sinkhole explicitly', same verdict.
  1.7.1 (18 Oct 2026, the customer B / customer C fix sessions): web-UI labels for DNS categories, LOG-SYSLOG counts the Strata Logging Service /
  Panorama, LOG-SYSTEM-CONFIG needs a destination that exists, logging.cloud_forwarding stays when a collector connects, the firewall's own
  service rules are not 'rules without profiles', User-ID coverage is not judged outside working hours, GlobalProtect MFA / lockout and the
  administrator lockout are judged from the config, long lists are never cut silently.
  1.7.2 (18 Oct 2026, customer B fixes 4-10): DNS setup (providers, internal names, own rule), URL alert vs allowed per profile, encrypted-dns
  usage before blocking, administrator logins per permitted entry, ATP inline analysis (inactive models, predefined vulnerability profiles),
  licence coverage per profile / rule, an unused MGT port.
  1.7.3: unplanned restarts explained from the system log (silence, upstream lost first), history checks resolved after a fix, new denies by a
  catch-all rule.
  1.9.5: site-to-site tunnels up / idle / DOWN with the cause (VT*), NET-VPN-INBOUND partly met unless the tunnel is down, VPN-peer rules with 0 hits
  kept (H1), counters at their line (C1), device-certificate renewal (E1), WildFire counters since the restart (W1), URL risk ratings (U1), API
  key algorithm (K1), show vpn flow parser (F1).
  1.9.6: decryption readiness and internet link use (DR*) - link use from the default-route interface's own counters, never 'show session
  info' throughput (PH-210); Forward Proxy Ready, QUIC block, busy dataplane, contracted rate, tunnel / configured default route, parsers.
  POL-UNKNOWN-APPS (X1, PH-211: unknown-udp / unknown-tcp to the internet; a QUIC block by application only is incomplete) and PRF-DNS-DOH
  (X2, PH-212: dns-over-https allowed past the DNS inspection). Cloud client 'Aborted / stream closed' on a connected, Ready client = recovered (CC1, PH-214).

    ../tools/py -I tools/fixture_test.py [--json]     exit 0 = every case as expected; output: one line per case (case, expected, got, why)
"""
import io
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from pan_health import bestpractice, parse   # noqa: E402
from pan_health.engine import ConfigSource, run   # noqa: E402

CATS4 = ['command-and-control', 'malware', 'phishing', 'ransomware']


def config(rules='', addresses='', url='', spyware='', groups='', vsys_extra='', shared='', devcfg=''):
    mem = lambda xs: ''.join(f'<member>{x}</member>' for x in xs)
    return ET.fromstring(f'''<config version="11.2.0"><devices><entry name="localhost.localdomain">
<deviceconfig><system><hostname>fixture</hostname></system>{devcfg}</deviceconfig>
<network><interface><ethernet>
 <entry name="ethernet1/1"><layer3><ip><entry name="198.51.100.2/30"/></ip></layer3></entry>
 <entry name="ethernet1/2"><layer3><ip><entry name="10.0.0.1/24"/></ip></layer3></entry></ethernet></interface>
 <virtual-router><entry name="default"><routing-table><ip><static-route><entry name="internet"><destination>0.0.0.0/0</destination>
  <interface>ethernet1/1</interface><nexthop><ip-address>198.51.100.1</ip-address></nexthop></entry></static-route></ip></routing-table></entry></virtual-router></network>
<vsys><entry name="vsys1">
 <zone><entry name="outside"><network><layer3>{mem(['ethernet1/1'])}</layer3></network></entry>
       <entry name="inside"><network><layer3>{mem(['ethernet1/2'])}</layer3></network></entry></zone>
 <address>{addresses}</address><address-group>{groups}</address-group>
 <profiles><url-filtering>{url}</url-filtering><spyware>{spyware}</spyware></profiles>
 <rulebase><security><rules>{rules}</rules></security></rulebase>{vsys_extra}
</entry></vsys></entry></devices><shared>{shared}</shared></config>''')


def rule(name, frm, to, src=('any',), app=('any',), svc=('application-default',), url=None, spy=None, negate=False):
    mem = lambda xs: ''.join(f'<member>{x}</member>' for x in xs)
    prof = ''.join(f'<{k}>{mem([v])}</{k}>' for k, v in (('url-filtering', url), ('spyware', spy)) if v)
    return (f'<entry name="{name}"><from>{mem(frm)}</from><to>{mem(to)}</to><source>{mem(src)}</source><destination>{mem(["any"])}</destination>'
            f'<application>{mem(app)}</application><service>{mem(svc)}</service><action>allow</action>'
            + ('<negate-source>yes</negate-source>' if negate else '') + (f'<profile-setting><profiles>{prof}</profiles></profile-setting>' if prof else '')
            + '<log-end>yes</log-end></entry>')


def url_profile(name, block, alert=()):
    mem = lambda xs: ''.join(f'<member>{x}</member>' for x in xs)
    return f'<entry name="{name}"><block>{mem(block)}</block><alert>{mem(alert)}</alert></entry>'


def get(cfg, cid, **kw):
    # Historical topology fixtures explicitly declare intended site roles/baseline.
    kw.setdefault('internet_zones', ['outside'])
    kw.setdefault('site_policy', {'recon_max_events_per_second':10,'require_recon_blocking':True})
    return next(r for r in bestpractice.Audit(cfg, **kw).run() if r['check_id'] == cid)


CASES = []


def case(name, expect):
    def deco(fn):
        CASES.append((name, expect, fn))
        return fn
    return deco


# --- 1. predefined URL profile -------------------------------------------------------------------------------------------------
OUT = lambda url: rule('users out', ['inside'], ['outside'], url=url)
LIVE_DEFAULT = {'default': {'block': ['adult', 'malware', 'phishing', 'command-and-control', 'ransomware', 'grayware', 'compromised-website'],
                            'alert': ['newly-registered-domain']}}


@case('1a predefined default, live copy blocks the four', 'SILENT: pass, no "does not block"')
def _():
    r = get(config(OUT('default')), 'PRF-URL-MALICIOUS', predefined_url=LIVE_DEFAULT, predefined_basis='read from the live API')
    return r['status'] == 'pass' and 'does not block' not in r['evidence'] and 'predefined' in r['evidence'], r


@case('1b predefined default, no copy in source remains unresolved', 'NOT TESTED: a different capture is not profile evidence')
def _():
    r = get(config(OUT('default')), 'PRF-URL-MALICIOUS', content_version='9160-10295')
    return r['status'] == 'untested' and 'does not block' not in r['evidence'] and 'not tested' in r['evidence'], r


@case('1c unknown predefined profile name', 'SILENT: untested (NOT TESTED), never "does not block"')
def _():
    rs = {r['check_id']: r for r in bestpractice.Audit(config(OUT('vendor-only'))).run()}
    ok = all(rs[c]['status'] == 'untested' and 'does not block' not in rs[c]['evidence'] and 'not tested' in rs[c]['evidence']
             for c in ('PRF-URL-MALICIOUS', 'PRF-URL-SUSPICIOUS'))
    return ok, {c: (rs[c]['status'], rs[c]['evidence'][:160]) for c in ('PRF-URL-MALICIOUS', 'PRF-URL-SUSPICIOUS', 'PRF-URL-UNLISTED')}


@case('1d own profile without malware', 'FIRE: fail "does not block malware"')
def _():
    r = get(config(OUT('weak'), url=url_profile('weak', ['command-and-control', 'phishing', 'ransomware'])), 'PRF-URL-MALICIOUS')
    return r['status'] == 'fail' and 'weak: no explicit Block action recorded for malware' in r['evidence'], r


@case('1e predefined default whose live copy lacks malware', 'FIRE: fail + clone advice (predefined cannot be edited)')
def _():
    live = {'default': {'block': ['command-and-control', 'phishing', 'ransomware']}}
    r = get(config(OUT('default')), 'PRF-URL-MALICIOUS', predefined_url=live, predefined_basis='read from the live API')
    adv = ' '.join(r.get('advice', {}).get('steps', [])) + ' '.join(r.get('advice', {}).get('cli', []))
    return r['status'] == 'fail' and 'default: no explicit Block action recorded for malware' in r['evidence'] and 'Clone' in adv and 'default-best-practice' in adv, r


@case('1f another capture content version is not this input profile evidence', 'NOT TESTED for both versions')
def _():
    rows=[get(config(OUT('default')),'PRF-URL-SUSPICIOUS',content_version=v) for v in ('8900-8988','9160-10295')]
    return all(r['status']=='untested' for r in rows),[r['status'] for r in rows]


@case('1g NOT TESTED reaches every product as status unknown, not scored', 'SILENT: engine status unknown, score ignores it')
def _():
    res, _ = run(ConfigSource(config(OUT('vendor-only'))), only={'best-practice'})
    r = next(x for x in res if x['check_id'] == 'bestpractice.PRF-URL-MALICIOUS')
    sc = next(x for x in res if x['check_id'] == 'bestpractice.score')
    return r['status'] == 'unknown' and 'not tested' in r['summary'] and sc['evidence']['counts']['untested'] >= 2, (r['status'], r['summary'][:120], sc['summary'])


# --- 2. POL-INBOUND-ANY sources ------------------------------------------------------------------------------------------------
ADDR = ('<entry name="ext_eduroam0.research.example.net"><ip-netmask>4.3.2.1/32</ip-netmask></entry>'
        '<entry name="partner.example.org"><fqdn>partner.example.org</fqdn></entry>'
        '<entry name="internet-all"><ip-netmask>0.0.0.0/0</ip-netmask></entry>')
GRP = '<entry name="partners"><static><member>partner.example.org</member><member>ext_eduroam0.research.example.net</member></static></entry>'
IN = lambda src, app=('radius', 'ping'), svc=('any',), negate=False: config(
    rule('eduroam in', ['inside', 'outside'], ['inside'], src=src, app=app, svc=svc, negate=negate), addresses=ADDR, groups=GRP)


@case('2a named App-IDs + service ANY from FQDN / host objects (eduroam in)', 'SILENT here: pass; POL-APP-DEFAULT still lists it')
def _():
    cfg = IN(['ext_eduroam0.research.example.net', 'partner.example.org'])
    r, d = get(cfg, 'POL-INBOUND-ANY'), get(cfg, 'POL-APP-DEFAULT')
    return r['status'] == 'pass' and 'eduroam in' in d['evidence'] and d['status'] == 'partial', (r['evidence'], d['status'])


@case('2b same rule from an address group of FQDN / host objects', 'SILENT: pass')
def _():
    r = get(IN(['partners']), 'POL-INBOUND-ANY')
    return r['status'] == 'pass', r


@case('2c same rule from source any', 'FIRE: fail, "from any source"')
def _():
    r = get(IN(['any']), 'POL-INBOUND-ANY')
    return r['status'] == 'fail' and 'from any source' in r['evidence'], r


@case('2d source = object holding 0.0.0.0/0', 'FIRE: fail')
def _():
    r = get(IN(['internet-all']), 'POL-INBOUND-ANY')
    return r['status'] == 'fail', r


@case('2e negated source', 'FIRE: fail')
def _():
    r = get(IN(['partner.example.org'], negate=True), 'POL-INBOUND-ANY')
    return r['status'] == 'fail', r


@case('2f application ANY from an FQDN object', 'FIRE: partial, "application ANY"')
def _():
    r = get(IN(['partner.example.org'], app=('any',), svc=('any',)), 'POL-INBOUND-ANY')
    return r['status'] == 'partial' and 'application ANY' in r['evidence'], r


# --- 3. DNS sinkhole wording ---------------------------------------------------------------------------------------------------
def spy(actions):
    cats = ''.join(f'<entry name="{c}"><action>{a}</action></entry>' for c, a in actions.items())
    return (f'<entry name="as"><botnet-domains><sinkhole><ipv4-address>sinkhole.paloaltonetworks.com</ipv4-address></sinkhole>'
            f'<dns-security-categories>{cats}</dns-security-categories></botnet-domains></entry>')


DNS7 = ['pan-dns-sec-cc', 'pan-dns-sec-malware', 'pan-dns-sec-phishing', 'pan-dns-sec-grayware', 'pan-dns-sec-ddns', 'pan-dns-sec-recent', 'pan-dns-sec-parked']
SPY = lambda actions: config(rule('users out', ['inside'], ['outside'], spy='as'), spyware=spy(actions))


@case("3a action 'default' on C2", "NOT TESTED: default is not an explicit captured action")
def _():
    r = get(SPY({**{c: 'sinkhole' for c in DNS7}, 'pan-dns-sec-cc': 'default'}), 'PRF-DNS-SINKHOLE')
    return r['status'] == 'untested' and 'no single recognised category/action entry recorded' in r['evidence'], r


@case("3b action 'allow' on dynamic DNS", "FIRE: partial, 'not sinkholed: Dynamic DNS Hosted Domains [pan-dns-sec-ddns] (allow)'")
def _():
    r = get(SPY({**{c: 'sinkhole' for c in DNS7}, 'pan-dns-sec-ddns': 'allow'}), 'PRF-DNS-SINKHOLE')
    return r['status'] == 'partial' and 'Dynamic DNS Hosted Domains [pan-dns-sec-ddns] (allow)' in r['evidence'], r


@case('3c every category sinkholed', 'SILENT: pass')
def _():
    r = get(SPY({c: 'sinkhole' for c in DNS7}), 'PRF-DNS-SINKHOLE')
    return r['status'] == 'pass' and 'not set' not in r['evidence'], r


@case('3d sinkhole advice names the web-UI path and labels', 'Review names DNS Policies and category; no automatic sinkhole command')
def _():
    r = get(SPY({**{c: 'sinkhole' for c in DNS7}, 'pan-dns-sec-parked': 'allow'}), 'PRF-DNS-SINKHOLE')
    st, cli = ' '.join(r['advice']['steps']), ' '.join(r['advice'].get('cli',[]))
    return 'DNS Policies' in st and 'Parked Domains [pan-dns-sec-parked]' in st and not cli, r['advice']


# --- 1.7.1: logging (LOG-SYSLOG, LOG-SYSTEM-CONFIG, logging.cloud_forwarding) ---------------------------------------------------
CLOUD = '<setting><logging><logging-service-forwarding><enable>yes</enable></logging-service-forwarding></logging></setting>'
ACTIVE = [dict(name='RECEPTR04USSTG', ip='34.32.184.17', source='', status='active', active=True, rate=12, types={})]


@case('5a cloud logging on, collector active (customer B 18 Oct)', 'REVIEW: configured collector named; receipt is unverified')
def _():
    r = get(config(devcfg=CLOUD), 'LOG-SYSLOG', collectors=ACTIVE)
    return r['status'] == 'review' and 'RECEPTR04USSTG' in r['evidence'], r


@case('5b cloud logging on, no collector connection active', 'FIRE: LOG-SYSLOG partial')
def _():
    r = get(config(devcfg=CLOUD), 'LOG-SYSLOG', collectors=[dict(ACTIVE[0], status='inactive', active=False)])
    return r['status'] == 'partial' and 'no log collector connection is active' in r['evidence'], r


@case('5c no syslog, no Panorama, cloud logging off', 'FIRE: LOG-SYSLOG fail')
def _():
    r = get(config(), 'LOG-SYSLOG')
    return r['status'] == 'fail', r


SYSCFG = lambda dest: ''.join(f'<{t}><match-list><entry name="all"><filter>All Logs</filter>{dest}</entry></match-list></{t}>' for t in ('system', 'config'))


@case('5d system + config match lists send to Panorama, but no Panorama and cloud logging off', 'FIRE: LOG-SYSTEM-CONFIG fail, "reach no destination"')
def _():
    r = get(config(shared=f'<log-settings>{SYSCFG("<send-to-panorama>yes</send-to-panorama>")}</log-settings>'), 'LOG-SYSTEM-CONFIG')
    return r['status'] == 'fail' and 'reach no destination' in r['evidence'], r


@case('5e same match lists with an existing syslog server profile', 'SILENT: LOG-SYSTEM-CONFIG pass')
def _():
    sl = '<syslog><entry name="SIEM"><server><entry name="s1"><server>192.0.2.10</server></entry></server></entry></syslog>'
    r = get(config(shared=f'<log-settings>{sl}{SYSCFG("<send-syslog><member>SIEM</member></send-syslog>")}</log-settings>'), 'LOG-SYSTEM-CONFIG')
    return r['status'] == 'pass' and 'syslog SIEM' in r['evidence'], r


@case('5f cloud logging connected: logging.cloud_forwarding stays (stable id) next to the collector row', 'INFO: connection only; no per-type transmission evidence')
def _():
    from pan_health import checks
    res, _ = run(ConfigSource(config(devcfg=CLOUD)), provided={'logging': ACTIVE, 'system': {'time': 'Sun Oct 18 13:41:00 2026'}, 'licences': []},
                 checks=[('logging.cloud_forwarding', 'logging', 'Log forwarding', checks.log_forwarding)])
    ids = {r['check_id']: r['status'] for r in res}
    return ids.get('logging.cloud_forwarding') == 'info' and 'logging.collector.RECEPTR04USSTG' in ids, ids


# --- 1.7.1: own-traffic rules, User-ID by time of day, authentication --------------------------------------------------------------
OWNADDR = '<entry name="fw_wan"><ip-netmask>198.51.100.2/32</ip-netmask></entry>'
OWNRULE = lambda apps: rule('Palo Alto Wildfire and PAN-DB-Cloud', ['outside'], ['outside'], src=['fw_wan'], app=apps, svc=['service-https'])


@case("6a the firewall's own service rule without profiles (customer C)", 'SILENT: POL-PROFILES pass, rule named as not counted')
def _():
    r = get(config(OWNRULE(['paloalto-wildfire-cloud', 'pan-db-cloud']), addresses=OWNADDR), 'POL-PROFILES')
    return r['status'] == 'pass' and 'not counted: Palo Alto Wildfire and PAN-DB-Cloud' in r['evidence'], r


@case('6b same rule that also allows ssh', 'FIRE: counted as an allow rule without profiles')
def _():
    r = get(config(OWNRULE(['paloalto-wildfire-cloud', 'ssh']), addresses=OWNADDR), 'POL-PROFILES')
    return r['status'] != 'pass' and 'without profiles: Palo Alto Wildfire' in r['evidence'], r


def uid(time):
    from pan_health import deep
    cfg = config(vsys_extra='<user-id-collector><server-monitor><entry name="dc1"/></server-monitor></user-id-collector>')
    res, _ = run(ConfigSource(cfg), provided={'system': {'time': time}, 'ip_user_count': 1, 'arp_count': 193},
                 checks=[('identity.userid', 'identity', 'User-ID', deep.userid)])
    return res[0]


@case('7a User-ID coverage 1 % on Sunday 13:41 (customer C)', 'REVIEW: user-device denominator unknown, no percentage inferred from ARP')
def _():
    r = uid('Sun Oct 18 13:41:00 2026')
    return r['status'] == 'review' and r['evidence']['coverage_pct'] is None and 'outside configured working hours' in r['summary'], r


@case('7b same mapping count on Tuesday 10:00', 'REVIEW: ARP neighbours are not an eligible-user denominator')
def _():
    r = uid('Tue Oct 20 10:00:00 2026')
    return r['status'] == 'review' and r['evidence']['eligible_user_devices'] is None, r


def gp(profiles, ref, seq='', devcfg=''):
    portal = (f'<global-protect><global-protect-portal><entry name="GP"><portal-config><client-auth><entry name="ca"><authentication-profile>{ref}'
              '</authentication-profile></entry></client-auth></portal-config></entry></global-protect-portal><global-protect-gateway><entry name="GW">'
              f'<client-auth><entry name="ca"><authentication-profile>{ref}</authentication-profile></entry></client-auth></entry></global-protect-gateway></global-protect>')
    rs = {r['check_id']: r for r in bestpractice.Audit(config(vsys_extra=portal + f'<authentication-profile>{profiles}</authentication-profile>'
                                                                 + (f'<authentication-sequence>{seq}</authentication-sequence>' if seq else ''), devcfg=devcfg)).run()}
    return rs['GP-MFA'], rs['GP-LOCKOUT'], rs['MGT-ADMIN-LOCKOUT']


LOCAL = '<entry name="gp_local"><method><local-database/></method><multi-factor-auth><mfa-enable>no</mfa-enable></multi-factor-auth></entry>'
LDAP = '<entry name="ad"><method><ldap><server-profile>dc</server-profile></ldap></method><multi-factor-auth><mfa-enable>no</mfa-enable></multi-factor-auth></entry>'


@case('9a GlobalProtect on a local-database profile, no MFA, no lockout (customer C gp_local)', 'FIRE: GP-MFA fail, GP-LOCKOUT fail')
def _():
    m_, l_, _a = gp(LOCAL, 'gp_local')
    return m_['status'] == 'fail' and l_['status'] == 'fail' and 'gp_local (local database' in m_['evidence'], (m_['evidence'][:200], l_['evidence'][:200])


@case('9b sequence LDAP + local (customer A, AUTH_SEQ)', 'FIRE: GP-MFA fail; GP-LOCKOUT fail (local) and notes the directory lockout for LDAP')
def _():
    m_, l_, _a = gp(LOCAL + LDAP, 'SEQ', seq='<entry name="SEQ"><authentication-profiles><member>ad</member><member>gp_local</member></authentication-profiles></entry>')
    return m_['status'] == 'fail' and 'sequence SEQ' in m_['evidence'] and l_['status'] == 'fail' and "directory policy is separately unverified" in l_['evidence'], (m_['evidence'][:240], l_['evidence'][:240])


@case('9c LDAP only, no lockout', 'FIRE: GP-LOCKOUT partial (directory lockout still applies), not fail')
def _():
    _m, l_, _a = gp(LDAP, 'ad')
    return l_['status'] == 'partial', l_


@case('9d local profile with MFA and lockout', 'FIRE: GP-MFA fail (additional Factors not enforced for GP); GP-LOCKOUT pass')
def _():
    good = LOCAL.replace('<mfa-enable>no</mfa-enable>', '<mfa-enable>yes</mfa-enable>').replace('</entry>', '<lockout><failed-attempts>5</failed-attempts><lockout-time>30</lockout-time></lockout></entry>')
    m_, l_, _a = gp(good, 'gp_local')
    return m_['status'] == 'fail' and l_['status'] == 'pass', (m_, l_)


@case('9e SAML profile', 'SILENT: GP-MFA check by hand at the identity provider, GP-LOCKOUT unverified provider policy')
def _():
    m_, l_, _a = gp('<entry name="sso"><method><saml-idp><server-profile>entra</server-profile></saml-idp></method></entry>', 'sso')
    return m_['status'] == 'manual' and l_['status'] == 'untested', (m_, l_)


@case('9f admin lockout missing / set', 'No account inventory: no all-account pass; explicit5/30 retained separately')
def _():
    no = gp(LOCAL, 'gp_local')[2]
    yes = gp(LOCAL, 'gp_local', devcfg='<setting><management><admin-lockout><failed-attempts>5</failed-attempts><lockout-time>30</lockout-time></admin-lockout></management></setting>')[2]
    return no['status'] == yes['status'] == 'untested' and no['authentication_assessment']['global_management_settings']['failed_attempts']['state']=='absent' and yes['authentication_assessment']['global_management_settings']['failed_attempts']['parsed']==5, (no['evidence'], yes['evidence'])


@case('T1 a very long list is shortened at a list boundary, never silently', 'SILENT: marker in the evidence, full list in evidence_full / full_text')
def _():
    a = bestpractice.Audit(config())
    long = ', '.join(f'category-{i:03d}' for i in range(400))
    a.add('X-LONG', 'Test', 'long list', 'low', 'partial', long, '-')
    r = a.results[-1]
    return r['evidence'].endswith('(shortened - open complete evidence for the full list)') and r['evidence_full'] == long and \
        r['evidence'].rsplit(' ...', 1)[0].endswith(tuple(f'category-{i:03d}' for i in range(400))), (len(r['evidence']), r['evidence'][-90:])


# --- 1.7.2: DNS setup, URL alert vs allowed, encrypted-dns usage, logins per permitted entry, ATP, licence coverage, MGT port ----------
def dns(primary, secondary='', extra_addr=''):
    from pan_health import deep
    ds = f'<dns-setting><servers><primary>{primary}</primary>' + (f'<secondary>{secondary}</secondary>' if secondary else '') + '</servers></dns-setting>'
    cfg = config(addresses=extra_addr)
    cfg.find('.//deviceconfig/system').append(ET.fromstring(ds))
    res, _ = run(ConfigSource(cfg), provided={'dns_mgmt': 'Queries forwarded to servers: 1000\nResponses received from servers: 999'},
                 checks=[('system.dns', 'system', 'Firewall DNS', deep.dns_mgmt)])
    return res[0]


@case('11a one DNS server', 'INFO/REVIEW is based on captured counters; no public provider substitution')
def _():
    r = dns('8.8.8.8')
    return r['status'] == 'review' and '1.1.1.1' not in str(r.get('advice')) and r['evidence']['loss_pct'] is None, r['summary']

@case('11b same-provider DNS servers', 'No provider-diversity fault')
def _():
    r=dns('8.8.8.8','8.8.4.4')
    return r['status']=='review' and 'single point of failure' not in r['summary'],r['summary']

@case('11c mixed-provider DNS servers', 'Captured counter gap is a review, not measured loss')
def _():
    r=dns('8.8.8.8','1.1.1.1')
    return r['status']=='review' and r['evidence']['response_gap']==1,r['summary']

@case('11d internal FQDN suffix', 'Name suffix does not establish required resolver design')
def _():
    r=dns('8.8.8.8','1.1.1.1','<entry name="dc01"><fqdn>dc01.corp.local</fqdn></entry>')
    return 'an internal resolver must' not in r['summary'] and r['evidence']['name_dependencies'][0]['name']=='dc01.corp.local',r['summary']

@case('11e public FQDN inventory', 'Captured dependency retained without inferred internal/public correctness')
def _():
    r=dns('8.8.8.8','1.1.1.1','<entry name="eduroam"><fqdn>ext-eduroam0.research.example.net</fqdn></entry>')
    return r['evidence']['name_dependencies'][0]['name']=='ext-eduroam0.research.example.net' and r['status']=='review',r['summary']


TWO = url_profile('users', ['malware', 'phishing', 'command-and-control', 'ransomware', 'grayware'],
                  ['dynamic-dns', 'newly-registered-domain', 'parked', 'encrypted-dns']) + \
      url_profile('guest', ['malware', 'phishing', 'command-and-control', 'ransomware'], ['dynamic-dns'])
URLCFG = lambda: config(rule('staff out', ['inside'], ['outside'], url='users') + rule('guest wifi out', ['inside'], ['outside'], url='guest'), url=TWO)


@case('12a alert vs allowed without a log, every profile listed (customer B fix 6)', 'FIRE: both profiles, the two groups named apart')
def _():
    r = get(URLCFG(), 'PRF-URL-SUSPICIOUS')
    e = r['evidence']
    return ('users (staff out): on alert (logged, not blocked): dynamic-dns, newly-registered-domain, parked, encrypted-dns' in e
            and 'guest (guest wifi out)' in e and 'no explicit action recorded: grayware' in e.split('guest (')[1]), e


@case('13a encrypted-dns, no URL log in the input', 'FIRE: measure-first step, encrypted-dns not in the block CLI')
def _():
    r = get(URLCFG(), 'PRF-URL-SUSPICIOUS')
    st, cli = ' '.join(r['advice']['steps']), ' '.join(r['advice'].get('cli',[]))
    return 'who uses it is not in this input' in st and 'encrypted-dns' not in cli, (st[-300:], cli)


@case('13b encrypted-dns with usage per rule', 'FIRE: blocks first where it is not used')
def _():
    use = {'period': '7 days', 'categories': {'encrypted-dns': {'staff out': {'hits': 911, 'devices': 26}}}}
    r = get(URLCFG(), 'PRF-URL-SUSPICIOUS', url_usage=use)
    st = ' '.join(r['advice']['steps'])
    return 'staff out 911 hits / 26 devices' in st, st[-300:]


MGMT = ('<profiles><interface-management-profile><entry name="ext_mgmt"><https>yes</https><permitted-ip><entry name="10.0.0.0/24"/>'
        '<entry name="192.0.2.10/32"/></permitted-ip></entry></interface-management-profile></profiles>')


def mgmt_cfg():
    cfg = config()
    cfg.find('.//network').append(ET.fromstring(MGMT))
    cfg.find(".//network/interface/ethernet/entry[@name='ethernet1/2']/layer3").append(ET.fromstring('<interface-management-profile>ext_mgmt</interface-management-profile>'))
    return cfg


EVS = [dict(time='2026/10/15 09:00:00', eventid='general', subtype='general', description='User admin logged in via Web from 10.0.0.5 using https'),
       dict(time='2026/10/16 08:00:00', eventid='auth-success', subtype='auth',
            description="authenticated for user 'vpnuser'. auth profile 'gp_local', vsys 'vsys1', From: 192.0.2.10.")]


@case('14a logins per permitted entry (customer B fix 7); a GlobalProtect login does not count', 'REVIEW: owner purpose/retention required; no deletion command')
def _():
    r = get(mgmt_cfg(), 'MGT-PERMITTED-BREADTH', auth_events={'events': EVS, 'since': '2026/09/17'})
    st = ' '.join(r.get('advice', {}).get('steps', []))
    return r['status'] == 'review' and '10.0.0.0/24: 1 login(s) by admin' in r['evidence'] and '192.0.2.10/32: none' in r['evidence'] \
        and 'no removal is selected' in st and not r.get('advice',{}).get('cli'), (r['evidence'], st)


@case('14b no login events in the input', 'SILENT: no usage claim, verdict unchanged')
def _():
    r = get(mgmt_cfg(), 'MGT-PERMITTED-BREADTH', auth_events={'events': [], 'since': ''})
    return r['status'] == 'pass' and 'logins' not in r['evidence'], r['evidence']


def atp_cfg(spyware, group_vuln=''):
    grp = f'<entry name="g"><spyware><member>as</member></spyware>' + (f'<vulnerability><member>{group_vuln}</member></vulnerability>' if group_vuln else '') + '</entry>'
    r = rule('users out', ['inside'], ['outside']).replace('<log-end>', '<profile-setting><group><member>g</member></group></profile-setting><log-end>')
    return config(r, spyware=spyware, vsys_extra=f'<profile-group>{grp}</profile-group>')


MODELS = '<mica-engine-spyware-enabled><entry name="HTTP Command and Control detector"><inline-policy-action>alert</inline-policy-action></entry></mica-engine-spyware-enabled>'


@case('15a C2 detector models configured, inline cloud analysis off (customer B fix 8)', 'FIRE: missing flag remains unknown + review step')
def _():
    from pan_health import checks
    a = checks._atp_inline(atp_cfg(f'<entry name="as">{MODELS}</entry>'))
    return any('effective default unverified' in n for n in a['notes']) and any('Review the effective' in x for x in a['advice']['steps']), a['notes']


@case("15b predefined 'strict' vulnerability profile in a group", "FIRE: review captured settings; clone only if required; no guessed attachment CLI")
def _():
    from pan_health import checks
    a = checks._atp_inline(atp_cfg(f'<entry name="as">{MODELS}<cloud-inline-analysis>yes</cloud-inline-analysis></entry>', 'strict'))
    st = ' '.join(a['advice']['steps'])
    return "select 'strict', Clone" in st and 'If a required setting' in st and not a['advice'].get('cli') and any('on alert' in n for n in a['notes']), (a['notes'], st)


@case('16a inline categorization on 1 of 2 URL profiles (customer B fix 9)', 'FIRE: names the profile and rule that miss it')
def _():
    from pan_health import checks
    tw = TWO.replace('<entry name="users">', '<entry name="users"><cloud-inline-cat>yes</cloud-inline-cat>')
    a = checks._atp_inline(config(rule('staff out', ['inside'], ['outside'], url='users') + rule('guest wifi out', ['inside'], ['outside'], url='guest'), url=tw))
    t = checks._coverage(a['audit'], {'xpath': './/profiles/url-filtering/entry/cloud-inline-cat', 'text': 'yes'})
    return 'observed on 1 of 2 referenced URL profile(s) (users)' in t and 'not explicitly enabled on guest' in t, t


@case('17a MGT port link down, no gateway, no permitted IPs (customer B fix 10)', 'REVIEW "MGT port unused", never FAILED')
def _():
    r = get(config(), 'MGT-PERMITTED-IP', mgmt_link='down')
    return r['status'] == 'review' and 'MGT port unused' in r['evidence'], r


@case('17b MGT port link up, no permitted IPs (owner 1.7.4: management is site-specific)', 'REVIEW with the risk, never FAILED')
def _():
    r = get(config(), 'MGT-PERMITTED-IP', mgmt_link='up')
    return r['status'] == 'review' and 'every address that can reach the MGT port' in r['evidence'], r


def mgt_ips(*ents):
    cfg = config()
    cfg.find('.//deviceconfig/system').append(ET.fromstring('<permitted-ip>' + ''.join(f'<entry name="{e}"/>' for e in ents) + '</permitted-ip>'))
    return get(cfg, 'MGT-PERMITTED-IP')


@case('17c permitted IPs internal only (10.10.0.0/24)', 'SILENT: OK')
def _():
    r = mgt_ips('10.10.0.0/24')
    return r['status'] == 'pass', r


@case('17d a public permitted IP (remote management from the internet)', 'REVIEW naming the public entry and the risk')
def _():
    r = mgt_ips('10.10.0.0/24', '1.2.3.4/32')
    return r['status'] == 'review' and 'remote management from public address(es): 1.2.3.4/32' in r['evidence'], r


@case('17e admin services on an internet-facing interface (MGT-EXPOSED)', 'REVIEW (not FAILED) with who can reach it')
def _():
    cfg = mgmt_cfg()
    ifc = cfg.find(".//network/interface/ethernet/entry[@name='ethernet1/2']/layer3/interface-management-profile")
    cfg.find(".//network/interface/ethernet/entry[@name='ethernet1/2']/layer3").remove(ifc)
    cfg.find(".//network/interface/ethernet/entry[@name='ethernet1/1']/layer3").append(ET.fromstring('<interface-management-profile>ext_mgmt</interface-management-profile>'))
    r = get(cfg, 'MGT-EXPOSED')
    return r['status'] == 'review' and 'reachable from 10.0.0.0/24, 192.0.2.10/32' in r['evidence'], r


@case('17f REVIEW reaches every product as engine status review, not scored', 'engine status review; score ignores it')
def _():
    res, _ = run(ConfigSource(config()), options={}, only={'best-practice'})
    rs = {r['check_id']: r for r in res}
    return rs['bestpractice.MGT-PERMITTED-IP']['status'] == 'review' and rs['bestpractice.score']['status'] == 'info' and rs['bestpractice.score']['evidence']['unverified'] > 0, rs['bestpractice.score']['summary']


# --- 1.7.3: unplanned restarts explained, history resolved after a fix, new denies -------------------------------------------------
import datetime as _dt


def ev(t, sub, eid, desc='x', sev='informational'):
    return dict(time=t, severity=sev, subtype=sub, object='', eventid=eid, description=desc)


def minutes(day, start, end, step=1):
    a, b = _dt.datetime.strptime(f'{day} {start}', '%Y/%m/%d %H:%M'), _dt.datetime.strptime(f'{day} {end}', '%Y/%m/%d %H:%M')
    while a <= b:
        yield a.strftime('%Y/%m/%d %H:%M:%S')
        a += _dt.timedelta(minutes=step)


def starts(sl):
    from pan_health import deep, engine
    return deep.unplanned_starts(sl, deep.classify(sl), engine.DEFAULTS)


BASE = [ev(t, 'general', 'general') for t in minutes('2026/08/11', '06:00', '10:53')]
START = ev('2026/08/11 12:26:08', 'general', 'system-start', 'The system is starting up.')
BURST = [ev('2026/08/11 12:26:08', 'general', 'rasmgr-daemon-init')]
URLF = [ev(t, 'url-filtering', 'url-cloud-connection-failure') for t in minutes('2026/08/11', '09:40', '10:53', 2)]


@case('18a cloud failures begin after a quiet period, then the log goes silent for 1 h 33 min', 'Timeline: cloud failures precede gap; cause remains unverified')
def _():
    d = starts(BASE + URLF + BURST + [START])
    return len(d) == 1 and d[0]['cause_verified'] is False and d[0]['cloud_failures_precede_gap'] is True and 'UPS' not in d[0]['label'] and d[0]['lost'] == '2026/08/11 09:40' and d[0]['silence_min'] == 93, d


@case('18b silent 1 h 33 min, no cloud failures before', "Timeline: gap recorded; no power or upstream attribution")
def _():
    d = starts(BASE + BURST + [START])
    return len(d) == 1 and d[0]['cause_verified'] is False and 'power cut' not in d[0]['label'] and not d[0]['lost'], d


@case('18c restart 4 min after the last log line (boot burst in the same second skipped)', "Timeline: short gap without verified cause")
def _():
    sl = [ev(t, 'general', 'general') for t in minutes('2026/08/11', '06:00', '12:22')] + BURST + [START]
    d = starts(sl)
    return len(d) == 1 and d[0]['cause_verified'] is False and 'short log gap' in d[0]['label'] and d[0]['silence_min'] == 4, d


@case('18d cloud failures all day long (chronic)', 'SILENT on the upstream claim: the order cannot be told')
def _():
    chronic = [ev(t, 'url-filtering', 'url-cloud-connection-failure') for t in minutes('2026/08/11', '06:00', '10:53', 3)]
    d = starts(BASE + chronic + BURST + [START])
    return len(d) == 1 and 'UPS ran out' not in d[0]['label'] and d[0]['cause_verified'] is False and not d[0]['cloud_failures_precede_gap'] and 'frequent' in d[0]['label'], d


@case('18e shutdown logged before the start (planned)', 'SILENT: not listed')
def _():
    return starts(BASE + [ev('2026/08/11 12:20:00', 'general', 'system-shutdown')] + BURST + [START]) == [], 'listed'


def hist(fail_times, now, live_status):
    from pan_health import deep
    from pan_health.engine import result as res_
    sl = [ev(t, 'general', 'general') for t in minutes('2026/08/10', '00:00', '23:59', 30)] + \
         [ev(t, 'wildfire', 'wildfire-conn-failed', 'WildFire connection timeout') for t in fail_times]
    res, _ = run(ConfigSource(config()), provided={'syslog': sl, 'system': {'time': now}},
                 checks=[('cloud.wildfire', 'cloud', 'WildFire', lambda ctx: [res_('cloud.wildfire', 'cloud', 'WildFire', live_status, 'x')]),
                         ('cloud.wildfire_history', 'cloud', 'WildFire history', deep.wildfire_history)])
    return res[1]


FAILS = list(minutes('2026/08/10', '08:00', '12:00', 10))


@case('19a failures until 12:00, WildFire OK now, 3 h quiet (item 19)', 'SILENT: resolved - none since 12:00, OK')
def _():
    r = hist(FAILS, 'Mon Aug 10 15:00:00 2026', 'ok')
    return r['status'] == 'ok' and r['summary'].startswith('resolved - none since 2026/08/10 12:00'), r['summary']


@case('19b same, but only 10 min quiet', 'FIRE: verdict kept, says when it counts as resolved')
def _():
    r = hist(FAILS, 'Mon Aug 10 12:10:00 2026', 'ok')
    return r['status'] == 'bad' and 'counts as resolved after 30 min' in r['summary'], r['summary']


@case('19c WildFire still failing now', 'FIRE: not resolved')
def _():
    r = hist(FAILS, 'Mon Aug 10 15:00:00 2026', 'bad')
    return r['status'] != 'ok' and 'resolved' not in r['summary'], r['summary']


CLEAN = rule('cleanup', ['any'], ['any']).replace('<action>allow</action>', '<action>deny</action>')
TS = lambda denies, frm='2026/10/11 15:00:00': {'from': frm, 'until': '2026/10/18 15:00:00', 'basis': 'fixture',
                                              'denies': denies, 'allowed': [{'app': 'google-docs-base', 'rule': 'staff out', 'count': 900}]}
D = lambda src='10.1.1.5', app='google-docs-base', first='2026/10/18 08:16:00', n=5000: {'src': src, 'app': app, 'rule': 'cleanup', 'first': first,
                                                                                        'last': '2026/10/18 14:59:00', 'count': n}


def nd(ts):
    from pan_health import checks
    res, _ = run(ConfigSource(config(rule('staff out', ['inside'], ['outside']) + CLEAN)), provided={'traffic_summary': ts},
                 checks=[('policy.new_denies', 'policy', 'New denies', checks.new_denies)])
    return res[0]


@case('20a a server starts sending google-docs-base, dropped by the cleanup rule since 08:16 (item 20)', 'FIRE: WARNING, names where it was allowed')
def _():
    r = nd(TS([D()]))
    return r['status'] == 'warn' and 'new: google-docs-base from 10.1.1.5 denied by cleanup since 2026/10/18 08:16 (5,000; last 2026/10/18 14:59)' in r['summary'] \
        and 'allowed for staff out before' in r['summary'], r['summary']


@case('20g one burst of 26 in 47 s, not seen for a day (customer A http-video case)', 'INFO "one burst ... not seen since", not WARNING')
def _():
    d = dict(D(app='http-video', first='2026/10/17 16:56:22', n=26), last='2026/10/17 16:57:09')
    r = nd(TS([d]))
    return r['status'] == 'info' and 'one burst of 26 http-video from 10.1.1.5 denied by cleanup in 47 s' in r['summary'] and 'not seen since 2026/10/17 16:57' in r['summary'], r['summary']


@case('20b same from an internet address (scan to the cleanup rule)', 'SILENT: OK')
def _():
    r = nd(TS([D(src='5.6.7.8')]))
    return r['status'] == 'ok', r['summary']


@case('20c denied since before the last 24 h', 'SILENT: OK (not new)')
def _():
    r = nd(TS([D(first='2026/10/15 10:00:00')]))
    return r['status'] == 'ok', r['summary']


@case('20d a new ping', 'SILENT: OK (no new application in a ping)')
def _():
    r = nd(TS([D(app='ping')]))
    return r['status'] == 'ok', r['summary']


@case('20e traffic log of 20 hours only', 'SILENT: information - needs 2 days to compare')
def _():
    r = nd(TS([D()], frm='2026/10/17 19:00:00'))
    return r['status'] == 'info' and 'at least 2 days' in r['summary'], r['summary']


@case('20f tech support file / configuration only (no traffic log)', 'SILENT: not available -> NOT TESTED')
def _():
    from pan_health import checks
    res, _ = run(ConfigSource(config(CLEAN)), checks=[('policy.new_denies', 'policy', 'New denies', checks.new_denies)])
    return res[0]['status'] == 'unknown' and res[0]['summary'].startswith('not available'), res[0]['summary']


def vsup(ver):
    from pan_health import checks
    root = config()
    root.set('version', ver)   # the configuration of the same release (a mismatch is its own warning)
    res, _ = run(ConfigSource(root), provided={'system': {'sw-version': ver, 'time': 'Sun Oct 18 12:00:00 2026'}},
                 checks=[('system.version_support', 'system', 'Version', checks.version_support)])
    return res[0]


@case('V1 a release tested on real files (11.2)', 'OK, says how many real files')
def _():
    r = vsup('11.2.16')
    return r['status'] in ('ok', 'warn') and 'tested on' in r['summary'] and 'real files of PAN-OS 11.2' in r['summary'], r['summary']


@case('V2 a release supported without real files of it (12.1, 12.2 - same checks as 11.x)', 'NOT TESTED compatibility for releases supported only by simulation')
def _():
    r, r2 = vsup('12.1.2'), vsup('12.2.4')
    return r['status'] == 'unknown' and 'compatibility unverified' in r['summary'] and r2['status'] == 'unknown' and 'compatibility unverified' in r2['summary'], [r['summary'], r2['summary']]


@case('V3 outside supported major range (13.1)', 'NOT TESTED; no newest-release fallback')
def _():
    r = vsup('13.1.0')
    return r['status'] == 'unknown' and not r['evidence']['version_scope']['allowed'] and r['evidence']['health_checks_run'] is False, r['summary']


# --- L. licence-aware results (1.8.0, INT-0034; owner 18 Oct 2026: "if a feature is not licenensed by the test a user does, we should
# indicate not licensed"): NOT LICENSED only when the input HAS a licence list and none of the needed licences (tiers resolved) is valid ----
LSYS = {'time': 'Sun Oct 18 12:00:00 2026', 'sw-version': '11.2.4'}


def LIC(*feats, expired=()):
    return [{'feature': f, 'expires': 'January 01, 2029', 'expires_date': '2029-01-01', 'expired': 'no'} for f in feats] + \
           [{'feature': f, 'expires': 'January 01, 2025', 'expires_date': '2025-01-01', 'expired': 'yes'} for f in expired]


def licbp(cfg, lic, cid):
    from pan_health import checks
    res, _ = run(ConfigSource(cfg), provided={'system': LSYS, **({'licences': lic} if lic is not None else {})},
                 checks=[('bestpractice.score', 'best-practice', 'BP', checks.best_practice)])
    return next(r for r in res if r['check_id'] == 'bestpractice.' + cid), next(r for r in res if r['check_id'] == 'bestpractice.score')


LURLCFG = config(OUT('own-url'), url=url_profile('own-url', ['malware', 'phishing', 'command-and-control', 'ransomware']))


@case('L1 URL profile, licence list without any URL licence', 'Applicability unknown; required grant not recorded; component verdict retained')
def _():
    r, sc = licbp(LURLCFG, LIC('Threat Prevention', 'Premium'), 'PRF-URL-MALICIOUS')
    lic = r.get('licence') or {}
    return (r['status'] == 'unknown' and lic.get('recommend') == 'Advanced URL Filtering' and (lic.get('page') or {}).get('url', '').startswith('https://')
            and lic.get('adds') and r['evidence'].get('verdict_if_licensed') == 'pass' and sc['evidence']['counts']['untested'] >= 1), (r['status'], lic, sc['summary'])


@case('L2 only the higher tier (Advanced URL Filtering)', 'SILENT: judged normally - a higher tier includes URL Filtering')
def _():
    r, _ = licbp(LURLCFG, LIC('Advanced URL Filtering'), 'PRF-URL-MALICIOUS')
    return r['status'] == 'ok' and not r.get('licence'), (r['status'], r.get('licence'))


@case('L3 no licence list in the input (a configuration export)', 'SILENT: judged normally - unknown is never NOT LICENSED')
def _():
    r, _ = licbp(LURLCFG, None, 'PRF-URL-MALICIOUS')
    return r['status'] == 'ok' and not r.get('licence'), r['status']


@case('L4 expired PAN-DB row beside a valid Advanced URL Filtering', 'SILENT: licensed; licences.expiry INFO "included in Advanced URL Filtering"')
def _():
    from pan_health import checks
    lic = LIC('Advanced URL Filtering', expired=('PAN-DB URL Filtering',))
    r, _ = licbp(LURLCFG, lic, 'PRF-URL-MALICIOUS')
    res, _ = run(ConfigSource(LURLCFG), provided={'system': LSYS, 'licences': lic}, checks=[('licences.expiry', 'licences', 'L', checks.licences)])
    row = next(x for x in res[0]['evidence']['licences'] if x['feature'] == 'PAN-DB URL Filtering')
    return r['status'] == 'ok' and res[0]['status'] == 'ok' and row['status'] == 'info' and 'included in Advanced URL Filtering' in row.get('note', ''), (r['status'], res[0]['status'], row)


@case('L5 exact licence names, never a contained name', 'SILENT: Advanced Threat Prevention != Threat Prevention, Premium Partner != Premium')
def _():
    from pan_health import registry
    got = {n: (registry.licence_feature(n) or {}).get('id') for n in ('Advanced Threat Prevention', 'Threat Prevention', 'Premium Partner', 'Premium',
                                                                        'Advanced WildFire License', 'WildFire License', 'threat prevention ', 'Threat Prevention X')}
    return got == {'Advanced Threat Prevention': 'advanced_threat_prevention', 'Threat Prevention': 'threat_prevention', 'Premium Partner': 'support_premium_partner',
                   'Premium': 'support_premium', 'Advanced WildFire License': 'advanced_wildfire', 'WildFire License': 'wildfire',
                   'threat prevention ': 'threat_prevention', 'Threat Prevention X': None}, got


@case('L6 a health test without its licence (cloud.client.ADNS, no Advanced DNS Security)', 'Applicability unknown; original observation retained; no fix text')
def _():
    from pan_health import checks
    from pan_health.engine import Context, result
    ctx = Context(ConfigSource(config()), provided={'system': LSYS, 'licences': LIC('Threat Prevention', 'DNS Security')})
    r = checks.gate([result('cloud.client.ADNS', 'cloud', 'ADNS', 'bad', 'ADNS -> x · not connected', {}, 'fix it')], ctx)[0]
    ctx2 = Context(ConfigSource(config()), provided={'system': LSYS, 'licences': LIC('Advanced Threat Prevention', 'Advanced DNS Security')})
    r2 = checks.gate([result('cloud.client.ADNS', 'cloud', 'ADNS', 'bad', 'ADNS -> x · not connected', {}, 'fix it')], ctx2)[0]
    return (r['status'] == 'unknown' and 'required subscription record not found in supplied inventory' in r['summary'] and r['fix'] == ''
            and r['evidence']['verdict_if_licensed'] == 'bad' and r2['status'] == 'bad'), (r['status'], r['summary'][:120], r2['status'])


LSPY = ('<entry name="spy"><botnet-domains><sinkhole><ipv4-address>sinkhole.paloaltonetworks.com</ipv4-address></sinkhole><dns-security-categories>'
       + ''.join(f'<entry name="{c}"><action>default</action></entry>' for c in ('pan-dns-sec-cc', 'pan-dns-sec-malware', 'pan-dns-sec-phishing'))
       + '</dns-security-categories></botnet-domains></entry>')
LSPYCFG = config(rule('users out', ['inside'], ['outside'], spy='spy'), spyware=LSPY)


@case('L7 DNS sinkhole with Threat Prevention but no DNS Security', 'NOT TESTED: cloud categories not judged; local signature actions absent')
def _():
    r, _ = licbp(LSPYCFG, LIC('Threat Prevention'), 'PRF-DNS-SINKHOLE')
    lic = r.get('licence') or {}
    return r['status'] == 'unknown' and lic.get('part', '').startswith('DNS Security categories') and 'local DNS signature actions not recorded' in r['summary'], (r['status'], r['summary'][:200], lic.get('part'))


@case('L7b same with DNS Security licensed', "NOT TESTED: incomplete/default cloud actions; no missing-subscription block")
def _():
    r, _ = licbp(LSPYCFG, LIC('Threat Prevention', 'DNS Security'), 'PRF-DNS-SINKHOLE')
    return r['status'] == 'unknown' and not r.get('licence'), (r['status'], r.get('licence'))


@case('L8 HIP check without a GlobalProtect licence', 'FIRE: GP-HIP NOT LICENSED (portal and gateways need none - HIP does)')
def _():
    portal = ('<global-protect><global-protect-portal><entry name="GP"/></global-protect-portal><global-protect-gateway><entry name="GW"/>'
              '</global-protect-gateway></global-protect>')
    cfg = config(vsys_extra=portal)
    r, _ = licbp(cfg, LIC('Threat Prevention'), 'GP-HIP')
    r2, _ = licbp(cfg, LIC('GlobalProtect Gateway'), 'GP-HIP')
    return r['status'] == 'unknown' and (r.get('licence') or {}).get('recommend') == 'GlobalProtect' and r2['status'] == 'review', (r['status'], r2['status'])


@case('L9 DNS Security without Threat Prevention', 'SILENT: DNS Security does not count (it needs Threat Prevention or ATP)')
def _():
    from pan_health import registry
    import datetime as dt
    v1 = registry.valid_licences(LIC('DNS Security'), dt.date(2026, 10, 18))
    v2 = registry.valid_licences(LIC('DNS Security', 'Advanced Threat Prevention'), dt.date(2026, 10, 18))
    return 'dns_security' not in v1 and {'dns_security', 'threat_prevention'} <= v2, (sorted(v1), sorted(v2))


@case('L10 benchmark: Threat Prevention row beside ATP, DNS Security without Advanced', 'FIRE: TP INCLUDED (not counted twice); DNS Security offers the upgrade')
def _():
    from pan_health import checks
    lic = LIC('Threat Prevention', 'Advanced Threat Prevention', 'DNS Security')
    res, _ = run(ConfigSource(LSPYCFG), provided={'system': LSYS, 'licences': lic}, checks=[('licences.benchmark', 'licences', 'B', checks.licence_benchmark)])
    by = {r['check_id']: r for r in res}
    tp, dns = by['licences.value.threat_prevention'], by['licences.value.dns_security']
    up = dns.get('licence') or {}
    return (tp['evidence']['state'] == 'included' and 'threat_prevention' not in str(by['licences.benchmark']['evidence']['tally'].get('working', []))
            and up.get('kind') == 'upgrade' and up.get('recommend') == 'Advanced DNS Security' and up.get('adds')), (tp['evidence']['state'], up)


@case('L11 unknown and documented DLP licence strings', 'SILENT: unknown remains unverified; documented DLP label recognised')
def _():
    from pan_health import checks
    res, _ = run(ConfigSource(LSPYCFG), provided={'system': LSYS, 'licences': LIC('Brand New Subscription', 'Enterprise DLP')},
                 checks=[('licences.benchmark', 'licences', 'B', checks.licence_benchmark)])
    by = {r['evidence'].get('feature'): r for r in res if r['check_id'].startswith('licences.value.')}
    return (by['Brand New Subscription']['evidence']['state'] == 'unknown licence' and by['Brand New Subscription']['status'] == 'unknown'
            and by['Enterprise DLP']['evidence']['registry_id'] == 'enterprise_dlp' and by['Enterprise DLP']['evidence']['licence_status'] == 'valid'), {k: v['evidence']['state'] for k, v in by.items()}


@case('L12 dynamic updates without a WildFire licence', 'SILENT for WildFire: only threats / antivirus judged -> pass; WildFire grant not recorded in supplied inventory')
def _():
    us = ('<update-schedule><threats><recurring><hourly><action>download-and-install</action></hourly></recurring></threats><anti-virus><recurring>'
          '<hourly><action>download-and-install</action></hourly></recurring></anti-virus></update-schedule>')
    cfg = config(devcfg=f'<system>{us}</system>'.replace('<system>', '').replace('</system>', ''))
    cfg.find('.//deviceconfig/system').append(ET.fromstring(us))
    r, _ = licbp(cfg, LIC('Threat Prevention'), 'MGT-DYNAMIC-UPDATES')
    r2, _ = licbp(cfg, LIC('Threat Prevention', 'WildFire License'), 'MGT-DYNAMIC-UPDATES')
    return r['status'] == 'ok' and 'wildfire: subscription record not found in supplied inventory' in r['summary'] and r2['status'] == 'warn', (r['status'], r['summary'][:160], r2['status'])


def own_cfg(cloud_logging):
    cfg = config(rule('fw own out', ['inside'], ['outside'], src=('10.0.0.1',),
                      app=('paloalto-updates', 'paloalto-shared-services', 'ocsp', 'web-browsing', 'ssl', 'paloalto-wildfire-cloud', 'pan-db-cloud')))
    sysel = cfg.find('.//deviceconfig/system')
    sysel.append(ET.fromstring('<route><service><entry name="paloalto-updates"><source><interface>ethernet1/2</interface>'
                               '<address>10.0.0.1/24</address></source></entry></service></route>'))
    if cloud_logging:
        cfg.find('.//deviceconfig').append(ET.fromstring('<setting><logging><logging-service-forwarding><enable>yes</enable></logging-service-forwarding></logging></setting>'))
    return cfg


@case('L13 own-traffic rule: Logging Service licence, cloud logging off, no Device Security / DNS Security licence',
      'SILENT: no logging, IoT or DNS Security App-ID required (a dependency is no alternative; licensed is not used)')
def _():
    from pan_health import checks
    res, _ = run(ConfigSource(own_cfg(False)), provided={'system': LSYS, 'licences': LIC('Threat Prevention', 'Logging Service')},
                 checks=[('policy.own_traffic_rule', 'policy', 'O', checks.own_traffic_rule)])
    return res[0]['status'] == 'info' and not res[0]['evidence']['missing'], res[0]['summary'][:300]


@case('L13b same with cloud logging switched on', 'REVIEW: missing explicit App-ID; effective policy and cause unverified')
def _():
    from pan_health import checks
    res, _ = run(ConfigSource(own_cfg(True)), provided={'system': LSYS, 'licences': LIC('Threat Prevention', 'Logging Service')},
                 checks=[('policy.own_traffic_rule', 'policy', 'O', checks.own_traffic_rule)])
    return res[0]['status'] == 'review' and 'paloalto-logging-service' in res[0]['evidence']['missing'] and res[0]['evidence']['effective_policy'] == 'unverified', res[0]['summary'][:300]


# --- M. 1.8.1 lessons (firewall-fix sessions 18 Oct 2026): forwarding per log type, enhanced application logging, host bits -----------------
def fwd_cfg(types_sent, decrypt_rule=False, wildfire_rule=True):
    lines = ''.join(f'<entry name="{t}"><log-type>{t}</log-type><filter>All Logs</filter>'
                    + (f'<send-syslog><member>siem</member></send-syslog>' if t in types_sent else '') + '</entry>'
                    for t in ('traffic', 'threat', 'url', 'wildfire', 'decryption'))
    prof = (f'<log-settings><profiles><entry name="fwd"><match-list>{lines}</match-list></entry></profiles></log-settings>')
    wf = '<wildfire-analysis><member>wf</member></wildfire-analysis>' if wildfire_rule else ''
    r = (f'<entry name="users out"><from><member>inside</member></from><to><member>outside</member></to><source><member>any</member></source>'
         f'<destination><member>any</member></destination><application><member>web-browsing</member></application><service><member>application-default</member>'
         f'</service><action>allow</action><log-setting>fwd</log-setting><profile-setting><profiles><virus><member>av</member></virus>{wf}</profiles></profile-setting></entry>')
    dec = ('<decryption><rules><entry name="dec out"><action>decrypt</action><log-setting>fwd</log-setting></entry></rules></decryption>' if decrypt_rule else '')
    cfg = config(r, vsys_extra=prof, shared='<log-settings><syslog><entry name="siem"><server><entry name="a"><server>192.0.2.50</server></entry></server></entry></syslog></log-settings>')
    if dec:
        cfg.find('.//vsys/entry/rulebase').append(ET.fromstring(dec))
    return cfg


@case('M1 profile forwards traffic / threat / url but not wildfire, rule has a WildFire profile', 'FIRE: POL-LOGGING partial "NOT wildfire", step names the line + syslog profile')
def _():
    r = get(fwd_cfg({'traffic', 'threat', 'url'}), 'POL-LOGGING')
    st = ' '.join((r.get('advice') or {}).get('steps', []))
    return r['status'] == 'partial' and 'NOT wildfire' in r['evidence'] and 'the wildfire line' in st and 'syslog profile siem' in st, (r['status'], r['evidence'][:200], st[:200])


@case('M1b every type the rules create is forwarded; decryption line unsent but no decryption rule', 'REVIEW: destinations resolve; omitted log-end needs its default contract')
def _():
    r = get(fwd_cfg({'traffic', 'threat', 'url', 'wildfire'}), 'POL-LOGGING')
    return r['status'] == 'review' and bool(r['logging_assessment']['log_end_missing']), (r['status'], r['evidence'][:200])


@case('M1c a decryption rule uses the profile, decryption line unsent', 'FIRE: POL-LOGGING partial "NOT decryption"')
def _():
    r = get(fwd_cfg({'traffic', 'threat', 'url', 'wildfire'}, decrypt_rule=True), 'POL-LOGGING')
    return r['status'] == 'partial' and 'NOT decryption' in r['evidence'], (r['status'], r['evidence'][:200])


def eal(enhanced, cloud, vol=None):
    from pan_health import checks
    st = (f'<setting><logging><logging-service-forwarding><enable>{cloud}</enable></logging-service-forwarding>'
          f'<enhanced-application-logging><enable>{enhanced}</enable></enhanced-application-logging></logging></setting>')
    res, _ = run(ConfigSource(config(devcfg=st)), provided={'system': LSYS, **({'cloud_log_volume': vol} if vol else {})},
                 checks=[('logging.enhanced_app_logging', 'logging', 'E', checks.enhanced_app_logging)])
    return res[0]


@case('M2 enhanced application logging on, log forwarding to the cloud off, 7.9 GB in 3 days', 'REVIEW: traffic observed, collector receipt unverified, 2.6 GB a day')
def _():
    r = eal('yes', 'no', {'days': 3, 'sessions': 2623, 'bytes': 7_900_000_000, 'basis': 'traffic log'})
    return r['status'] == 'review' and 'collector receipt' in r['summary'] and r['evidence']['transmission'].startswith('traffic observed') and '2.6 GB a day' in r['summary'] and r.get('advice'), r['summary'][:240]


@case('M2b on together with log forwarding to the cloud', 'SILENT: INFO, no REVIEW')
def _():
    r = eal('yes', 'yes')
    return r['status'] == 'info' and 'regular cloud log forwarding enabled' in r['summary'], r['summary'][:160]


@case('M2c off', 'SILENT: INFO "off"')
def _():
    r = eal('no', 'no')
    return r['status'] == 'info' and r['summary'].startswith('globally disabled'), r['summary'][:160]


@case('M2d LOG-SYSLOG names enhanced application logs going to the cloud while cloud logging is off', 'configuration enabled; transmission and receipt unverified')
def _():
    st = ('<setting><logging><logging-service-forwarding><enable>no</enable></logging-service-forwarding>'
          '<enhanced-application-logging><enable>yes</enable></enhanced-application-logging></logging></setting>')
    r = get(config(devcfg=st), 'LOG-SYSLOG')
    return 'transmission and collector receipt unverified' in r['evidence'], r['evidence'][:200]


HB = lambda addrs, src='fw_out': config(rule('fw updates', ['inside'], ['outside'], src=(src,), app=('paloalto-updates',)), addresses=addrs)


@case('M3 the firewall interface address written with its mask (198.51.100.2/30) in the own-traffic rule', 'FIRE: POL-HOST-BITS owner review, preserve intended subnet')
def _():
    r = get(HB('<entry name="fw_out"><ip-netmask>198.51.100.2/30</ip-netmask></entry><entry name="pc"><ip-netmask>10.0.0.5/24</ip-netmask></entry>'), 'POL-HOST-BITS')
    cli = ' '.join((r.get('advice') or {}).get('cli', []))
    return (r['status'] == 'review' and 'fw_out = 198.51.100.2/30 matches the whole 198.51.100.0/30' in r['evidence'] and 'a firewall address' in r['evidence']
            and 'pc = 10.0.0.5/24' in r['evidence'] and not cli), (r['status'], r['evidence'][:300])


@case('M3b networks written as networks, hosts as /32', 'SILENT: POL-HOST-BITS pass')
def _():
    r = get(HB('<entry name="fw_out"><ip-netmask>198.51.100.2/32</ip-netmask></entry><entry name="lan"><ip-netmask>10.0.0.0/24</ip-netmask></entry>'), 'POL-HOST-BITS')
    return r['status'] == 'pass', (r['status'], r['evidence'][:200])


@case('M3c only an unused object with host bits set', 'REVIEW: intended scope unverified, excluded from score')
def _():
    r = get(HB('<entry name="fw_out"><ip-netmask>198.51.100.2/32</ip-netmask></entry><entry name="pc"><ip-netmask>10.0.0.5/24</ip-netmask></entry>'), 'POL-HOST-BITS')
    return r['status'] == 'review' and 'host bits set' in r['evidence'], (r['status'], r['evidence'][:200])


@case('M4 subnet is not a firewall-only source exemption', 'No exact own-source candidate inferred from a customer subnet')
def _():
    from pan_health import checks
    cfg = own_cfg(False)
    cfg.find('.//vsys/entry/address').append(ET.fromstring('<entry name="fwself"><ip-netmask>10.0.0.1/24</ip-netmask></entry>'))
    src = cfg.find('.//rulebase/security/rules/entry/source')
    src[0].text = 'fwself'
    res, _ = run(ConfigSource(cfg), provided={'system': LSYS, 'licences': LIC('Threat Prevention')},
                 checks=[('policy.own_traffic_rule', 'policy', 'O', checks.own_traffic_rule)])
    return not res[0]['evidence'].get('allow_rules') and 'no candidate allow rule' in res[0]['summary'], res[0]['summary'][:300]


# --- P. 1.9.0: the running-config audit folded in (published servers, broad override, shadowed rules, objects, VPN crypto, SNMP, banner,
# certificates) - neutral names, documentation addresses -------------------------------------------------------------------------------
PADDR = ('<entry name="srv_pub"><ip-netmask>198.51.100.10</ip-netmask></entry><entry name="srv_lan"><ip-netmask>10.0.0.10</ip-netmask></entry>'
         '<entry name="admin_pc"><ip-netmask>203.0.113.7</ip-netmask></entry>')


def prule(name, src=('any',), app=('ssh',), svc=('application-default',)):
    mem = lambda xs: ''.join(f'<member>{x}</member>' for x in xs)
    return (f'<entry name="{name}"><from><member>outside</member></from><to><member>inside</member></to><source>{mem(src)}</source>'
            f'<destination><member>srv_pub</member></destination><application>{mem(app)}</application><service>{mem(svc)}</service><action>allow</action></entry>')


def pub_cfg(rules, services=''):
    cfg = config(rules, addresses=PADDR)
    cfg.find('.//vsys/entry/rulebase').append(ET.fromstring(
        '<nat><rules><entry name="srv nat"><from><member>outside</member></from><to><member>outside</member></to><source><member>any</member></source>'
        '<destination><member>srv_pub</member></destination><service>any</service><destination-translation><translated-address>srv_lan</translated-address>'
        '</destination-translation></entry></rules></nat>'))
    if services:
        cfg.find('.//vsys/entry').append(ET.fromstring(f'<service>{services}</service>'))
    return cfg


@case('P1 SSH to a published server from any internet address', 'REVIEW: risky SSH reference retained; effective exposure unverified')
def _():
    r = get(pub_cfg(prule('srv ssh')), 'POL-PUBLISHED')
    return r['status'] == 'review' and 'ssh' in r['evidence'] and r['effective_policy'] == 'unverified' and not r['advice'].get('cli'), r


@case('P1b web only from any; SSH only from a listed admin address', 'REVIEW: classified application references, public purpose unverified')
def _():
    r = get(pub_cfg(prule('srv web', app=('ssl', 'web-browsing')) + prule('srv ssh', src=('admin_pc',))), 'POL-PUBLISHED')
    return r['status'] == 'review' and any(x['classification'] == 'web/mail application references' for x in r['published_candidates']) and 'public by design' not in r['evidence'], r


@case('P1c SSH from whole countries', 'REVIEW: country source reference retained')
def _():
    r = get(pub_cfg(prule('srv ssh', src=('ZA', 'GB'))), 'POL-PUBLISHED')
    return r['status'] == 'review' and 'whole countries (ZA, GB)' in r['evidence'] and r['effective_policy'] == 'unverified', r


@case('P1d app ssl on a custom service on an admin port (8006) from any', 'REVIEW: administration-related port heuristic retained')
def _():
    svc = '<entry name="console-x"><protocol><tcp><port>8006</port></tcp></protocol></entry>'
    r = get(pub_cfg(prule('srv console', app=('ssl',), svc=('console-x',)), services=svc), 'POL-PUBLISHED')
    return r['status'] == 'review' and 'port 8006' in r['evidence'] and 'heuristics' in r['assessment_limits'], r


@case('P1e log shows no completed session on the exposed rule', 'REVIEW: historical traffic retained; verify matching before changes')
def _():
    use = {'rules': {'srv ssh': {'sessions': 900, 'sources': 400, 'completed': 0, 'countries': {'CN': 500, 'US': 400}}}, 'basis': 'test'}
    r = get(pub_cfg(prule('srv ssh')), 'POL-PUBLISHED', inbound_usage=use)
    st = ' '.join((r.get('advice') or {}).get('steps', []))
    return '900 session(s)' in r['evidence'] and st.startswith('Review') and not r['advice'].get('cli') and 'disable' not in st, r


@case('P2 any-source web rule beside a country-limited web rule for the same server', 'FIRE: POL-BROAD-OVERRIDE REVIEW (owner decision) - candidate overlap, effective bypass unverified')
def _():
    r = get(pub_cfg(prule('srv web countries', src=('ZA',), app=('ssl',)) + prule('acme renew', app=('ssl', 'web-browsing'))), 'POL-BROAD-OVERRIDE')
    return r['status'] == 'review' and 'potential overlap: acme renew (any source)' in r['evidence'] and 'srv web countries' in r['evidence'], r['evidence'][:300]


@case('P2b only the country-limited rule', 'SILENT: POL-BROAD-OVERRIDE pass')
def _():
    r = get(pub_cfg(prule('srv web countries', src=('ZA',), app=('ssl',))), 'POL-BROAD-OVERRIDE')
    return r['status'] == 'pass', (r['status'], r['evidence'][:200])


@case('P3 a rule fully covered by an earlier any rule in the same zones', 'FIRE: POL-SHADOWED review, names both candidates')
def _():
    r = get(config(rule('users all', ['inside'], ['outside']) + rule('users web', ['inside'], ['outside'], app=('web-browsing',))), 'POL-SHADOWED')
    return r['status'] == 'review' and 'users web' in r['evidence'] and 'users all' in r['evidence'], r['evidence'][:200]


@case('P3b the later rule uses another zone', 'SILENT: POL-SHADOWED pass')
def _():
    r = get(config(rule('users all', ['inside'], ['outside']) + rule('dmz web', ['outside'], ['inside'], app=('web-browsing',))), 'POL-SHADOWED')
    return r['status'] == 'pass', (r['status'], r['evidence'][:200])


EDL = '<external-list><entry name="blocklist-x"><type><ip><url>https://lists.example/ips.txt</url></ip></type></entry></external-list>'


@case('P4 an external dynamic list no rule uses', 'REVIEW: bounded reference inventory; ownership and intended use unverified')
def _():
    r = get(config(rule('users web', ['inside'], ['outside']), vsys_extra=EDL), 'OBJ-UNUSED')
    return r['status'] == 'review' and 'blocklist-x' in r['evidence'] and 'explicit name references' in r['evidence'], r['evidence'][:200]


@case('P4b the list is used in a deny rule', 'SILENT: no unused-list finding')
def _():
    deny = rule('block list', ['outside'], ['inside'], src=('blocklist-x',)).replace('<action>allow</action>', '<action>deny</action>')
    r = get(config(deny + rule('users web', ['inside'], ['outside']), vsys_extra=EDL), 'OBJ-UNUSED')
    return 'blocklist-x' not in r['evidence'], (r['status'], r['evidence'][:200])


def vpn_cfg(ike_members, version='ikev2', ikev1=''):
    mem = lambda xs: ''.join(f'<member>{x}</member>' for x in xs)
    cfg = config()
    net = cfg.find('.//network')
    net.append(ET.fromstring(
        f'<ike><crypto-profiles><ike-crypto-profiles><entry name="p1"><encryption>{mem(ike_members[0])}</encryption><hash>{mem(ike_members[1])}</hash>'
        f'<dh-group>{mem(ike_members[2])}</dh-group></entry><entry name="default"><encryption><member>aes-128-cbc</member><member>3des</member></encryption>'
        '<hash><member>sha1</member></hash><dh-group><member>group2</member></dh-group></entry></ike-crypto-profiles></crypto-profiles>'
        f'<gateway><entry name="site-b"><protocol><version>{version}</version><ikev2><ike-crypto-profile>p1</ike-crypto-profile></ikev2>{ikev1}</protocol>'
        '<peer-address><ip>192.0.2.40</ip></peer-address></entry></gateway></ike>'))
    return cfg


@case('P5 IKE profile with 3DES / SHA-1 / group 2', 'FIRE: NET-VPN-CRYPTO FAILED names the gateway and the algorithms')
def _():
    r = get(vpn_cfg((['3des'], ['sha1'], ['group2'])), 'NET-VPN-CRYPTO')
    return r['status'] == 'fail' and 'gateway site-b' in r['evidence'] and '3des' in r['evidence'], r['evidence'][:200]


@case('P5b strong IKE profile', 'SILENT: NET-VPN-CRYPTO pass')
def _():
    r = get(vpn_cfg((['aes-256-gcm'], ['non-auth'], ['group20'])), 'NET-VPN-CRYPTO')
    return r['status'] == 'pass', (r['status'], r['evidence'][:200])


@case('P5c IKEv2 preferred, strong v2 profile, IKEv1 fallback on the default profile', 'FIRE: FAILED for the fallback (default = 3DES / SHA-1 / group 2)')
def _():
    r = get(vpn_cfg((['aes-256-gcm'], ['sha384'], ['group20']), version='ikev2-preferred'), 'NET-VPN-CRYPTO')
    return r['status'] == 'fail' and 'ikev1 fallback' in r['evidence'] and 'IKE profile default' in r['evidence'], r['evidence'][:200]


@case('P6 SNMP v2c and no login banner', 'FIRE: MGT-SNMP partial, MGT-BANNER fail')
def _():
    cfg = config()
    cfg.find('.//deviceconfig/system').append(ET.fromstring('<snmp-setting><access-setting><version><v2c><snmp-community-string>x</snmp-community-string></v2c></version></access-setting></snmp-setting>'))
    rs = {r['check_id']: r for r in bestpractice.Audit(cfg).run()}
    return rs['MGT-SNMP']['status'] == 'partial' and rs['MGT-BANNER']['status'] == 'fail', (rs['MGT-SNMP']['evidence'], rs['MGT-BANNER']['evidence'])


@case('P6b SNMP v3 and a login banner', 'SILENT: both pass')
def _():
    cfg = config()
    sysel = cfg.find('.//deviceconfig/system')
    sysel.append(ET.fromstring('<snmp-setting><access-setting><version><v3/></version></access-setting></snmp-setting>'))
    sysel.append(ET.fromstring('<login-banner>Authorised use only.</login-banner>'))
    rs = {r['check_id']: r for r in bestpractice.Audit(cfg).run()}
    return rs['MGT-SNMP']['status'] == 'pass' and rs['MGT-BANNER']['status'] == 'pass', (rs['MGT-SNMP']['evidence'], rs['MGT-BANNER']['evidence'])


def cert_run(used_expired=True, live=None):
    from pan_health import checks
    cfg = config(vsys_extra='<global-protect><global-protect-portal><entry name="GP"><portal-config><ssl-tls-service-profile>gp-tls</ssl-tls-service-profile></portal-config></entry></global-protect-portal></global-protect>')
    cfg.find('shared').append(ET.fromstring(
        '<certificate><entry name="gp-cert"><common-name>vpn.example</common-name><not-valid-after>' + ('Jan  1 00:00:00 2026 GMT' if used_expired else 'Jan  1 00:00:00 2028 GMT')
        + '</not-valid-after></entry><entry name="old-ca"><ca>yes</ca><not-valid-after>Jan  1 00:00:00 2020 GMT</not-valid-after></entry></certificate>'))
    cfg.find('shared').append(ET.fromstring('<ssl-tls-service-profile><entry name="gp-tls"><certificate>gp-cert</certificate></entry></ssl-tls-service-profile>'))
    res, _ = run(ConfigSource(cfg), provided={'system': LSYS, **({'mgmt_tls_cert': live} if live else {})}, checks=[('system.certificates', 'system', 'C', checks.certificates)])
    return res[0]


@case('P7 a certificate in use expired; an unused CA expired', 'FIRE: system.certificates FAILED for the used one; the unused one is clean-up only')
def _():
    r = cert_run(True)
    return r['status'] == 'bad' and 'EXPIRED and in use: gp-cert' in r['summary'] and 'expired but unused (clean-up): old-ca' in r['summary'], r['summary'][:300]


@case('P7b certificate in use valid; the file holds no web interface certificate', 'SILENT: OK, says the factory certificate is not in this input')
def _():
    r = cert_run(False)
    return r['status'] == 'ok' and 'factory certificate, not in this input' in r['summary'], r['summary'][:300]


@case('P7c live connection: the factory web certificate expires in 32 days', 'FIRE: WARNING - management web interface expiring')
def _():
    r = cert_run(False, {'not_after': 'Nov 19 12:00:00 2026 GMT', 'subject': 'CN=fw', 'issuer': 'CN=fw', 'self_signed': True, 'basis': 'TLS handshake'})
    return r['status'] == 'warn' and 'management web interface' in r['summary'] and 'expires in 32 days' in r['summary'], r['summary'][:300]


@case('P7d an expired certificate whose name equals a gateway host name, and one only an unused SSL/TLS profile names', 'SILENT: both unused - clean-up, not FAILED')
def _():
    from pan_health import checks
    cfg = config(vsys_extra='<global-protect><global-protect-portal><entry name="GP"><client-config><configs><entry name="a"><gateways><external><list>'
                            '<entry name="gw"><fqdn>vpn.example.org</fqdn></entry></list></external></gateways></entry></configs></client-config></entry>'
                            '</global-protect-portal></global-protect>')
    cfg.find('shared').append(ET.fromstring('<certificate><entry name="vpn.example.org"><not-valid-after>Jan  1 00:00:00 2024 GMT</not-valid-after></entry>'
                                            '<entry name="old-gp"><not-valid-after>Jan  1 00:00:00 2024 GMT</not-valid-after></entry></certificate>'))
    cfg.find('shared').append(ET.fromstring('<ssl-tls-service-profile><entry name="unused-tls"><certificate>old-gp</certificate></entry></ssl-tls-service-profile>'))
    res, _ = run(ConfigSource(cfg), provided={'system': LSYS}, checks=[('system.certificates', 'system', 'C', checks.certificates)])
    r = res[0]
    return r['status'] == 'ok' and 'clean-up' in r['summary'] and 'EXPIRED and in use' not in r['summary'], r['summary'][:300]


def admins_cfg(profiles):
    cfg = config(shared=f'<authentication-profile>{profiles}</authentication-profile>')
    users = ''.join(f'<entry name="{n}"><phash>$5$x</phash><permissions><role-based><{r}>yes</{r}></role-based></permissions></entry>'
                    for n, r in (('admin', 'superuser'), ('ops1', 'superuser'), ('ops2', 'superuser'), ('api-reader', 'superreader')))
    cfg.append(ET.fromstring(f'<mgt-config><users>{users}</users></mgt-config>'))
    return cfg


@case('A1 admin MFA advice when no profile has MFA (local database, plain LDAP)', 'FIRE: verify provider-enforced MFA first, no preselected CLI')
def _():
    r = get(admins_cfg('<entry name="local-db"><method><local-database/></method></entry><entry name="dir"><method><ldap/></method></entry>'), 'MGT-ADMIN-AUTH')
    adv = r.get('advice') or {}
    st = ' '.join(adv.get('steps', []))
    return 'Verify and configure provider-enforced MFA' in st and 'local-db (local-database)' in st and not adv.get('cli'), adv


@case('A1b a SAML profile exists; a read-only account', 'SILENT on the wrong profiles: offers SAML only, read-only account kept apart')
def _():
    r = get(admins_cfg('<entry name="sso"><method><saml-idp/></method></entry><entry name="dir"><method><ldap/></method></entry>'), 'MGT-ADMIN-AUTH')
    adv = r.get('advice') or {}
    st = ' '.join(adv.get('steps', []))
    cli = ' '.join(adv.get('cli', []))
    return ('sso: SAML' in st and 'dir' not in st.split('Read-only')[0] and not cli and 'ops1' in st and 'Read-only account(s) api-reader' in st), adv


@case('Q1 service routes and no service objects (1.9.1: service routes were counted as unused service objects)', 'SILENT: OBJ-UNUSED counts 0 services')
def _():
    cfg = config(rule('users web', ['inside'], ['outside']))
    cfg.find('.//deviceconfig/system').append(ET.fromstring(
        '<route><service><entry name="autofocus"><source><interface>ethernet1/1</interface></source></entry>'
        '<entry name="crl-status"><source><interface>ethernet1/1</interface></source></entry></service></route>'))
    r = get(cfg, 'OBJ-UNUSED')
    return 'service' not in r['evidence'] and 'autofocus' not in r['evidence'], r['evidence'][:200]


# --- R. 1.9.1 lessons (firewall-fix sessions 18 Oct 2026): remote access, RDP to a source list, SMTP source, NAT hygiene, VPN peers,
# trunk VLANs, zero log counters, ATP coverage by rule ---------------------------------------------------------------------------
@case('R1 WireGuard published from any address', 'REVIEW: remote-access reference, not web/mail classification')
def _():
    r = get(pub_cfg(prule('vpn wg', app=('wireguard',))), 'POL-PUBLISHED')
    return r['status'] == 'review' and 'remote-access reference' in r['evidence'] and 'public by design' not in r['evidence'], r


@case('R1b WireGuard only from a listed address', 'REVIEW: effective exposure unverified')
def _():
    r = get(pub_cfg(prule('vpn wg', src=('admin_pc',), app=('wireguard',))), 'POL-PUBLISHED')
    return r['status'] == 'review' and 'listed sources' in r['evidence'], r


@case('R2 RDP published to a listed source only', 'REVIEW: listed-source RDP reference without reachability assertion')
def _():
    r = get(pub_cfg(prule('srv rdp', src=('admin_pc',), app=('ms-rdp',))), 'POL-PUBLISHED')
    return r['status'] == 'review' and 'ms-rdp' in r['evidence'] and 'listed sources' in r['evidence'], r


@case('R3 inbound SMTP from any address', 'FIRE: POL-SMTP-SOURCE REVIEW with the provider feed in the advice')
def _():
    r = get(pub_cfg(prule('mail in', app=('smtp',))), 'POL-SMTP-SOURCE')
    st = ' '.join((r.get('advice') or {}).get('steps', []))
    return r['status'] == 'review' and 'saasedl.paloaltonetworks.com' in st, (r['status'], r['evidence'][:200])


@case('R3b inbound SMTP only from listed senders', 'SILENT: POL-SMTP-SOURCE pass')
def _():
    r = get(pub_cfg(prule('mail in', src=('admin_pc',), app=('smtp',))), 'POL-SMTP-SOURCE')
    return r['status'] == 'pass', (r['status'], r['evidence'][:200])


def nat_zone_cfg(to_zone):
    cfg = pub_cfg(prule('srv web', app=('ssl',)).replace('<to><member>inside</member></to>', f'<to><member>{to_zone}</member></to>'))
    cfg.find('.//vsys/entry/address').append(ET.fromstring('<entry name="srv_vpn"><ip-netmask>172.20.180.12</ip-netmask></entry>'))
    cfg.find('.//vsys/entry/rulebase/nat/rules/entry/destination-translation/translated-address').text = 'srv_vpn'
    cfg.find('.//network/interface').append(ET.fromstring('<tunnel><units><entry name="tunnel.1"/></units></tunnel>'))
    cfg.find('.//vsys/entry/zone').append(ET.fromstring('<entry name="vpnz"><network><layer3><member>tunnel.1</member></layer3></network></entry>'))
    cfg.find('.//static-route').append(ET.fromstring('<entry name="to-site"><destination>172.20.180.0/24</destination><interface>tunnel.1</interface></entry>'))
    return cfg


@case('R4 server routed into a VPN zone, the allow rule goes to another zone', 'FIRE: NET-NAT-HYGIENE review, route candidate')
def _():
    r = get(nat_zone_cfg('inside'), 'NET-NAT-HYGIENE')
    return r['status'] == 'review' and 'sits behind zone vpnz' in r['evidence'], (r['status'], r['evidence'][:240])


@case('R4b the allow rule goes to the zone the server is routed into', 'SILENT: no wrong-zone finding')
def _():
    r = get(nat_zone_cfg('vpnz'), 'NET-NAT-HYGIENE')
    return 'wrong zone' not in r['evidence'], (r['status'], r['evidence'][:240])


def snat_cfg(order):
    rules = {'all': '<entry name="internet out"><from><member>inside</member></from><to><member>outside</member></to><source><member>any</member></source>'
                    '<destination><member>any</member></destination><service>any</service><to-interface>ethernet1/1</to-interface><source-translation>'
                    '<dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface></interface-address></dynamic-ip-and-port></source-translation></entry>',
             'one': '<entry name="mail out"><from><member>inside</member></from><to><member>outside</member></to><source><member>srv_lan</member></source>'
                    '<destination><member>any</member></destination><service>any</service><source-translation><static-ip><translated-address>srv_pub'
                    '</translated-address></static-ip></source-translation></entry>'}
    cfg = config(addresses=PADDR)
    cfg.find('.//vsys/entry/rulebase').append(ET.fromstring(f"<nat><rules>{''.join(rules[k] for k in order)}</rules></nat>"))
    return cfg


@case('R5 a host source NAT below the catch-all source NAT (same egress interface)', 'FIRE: NET-NAT-HYGIENE review, source NAT order candidate')
def _():
    r = get(snat_cfg(['all', 'one']), 'NET-NAT-HYGIENE')
    return r['status'] == 'review' and 'mail out (below internet out)' in r['evidence'], (r['status'], r['evidence'][:240])


@case('R5b the host source NAT above the catch-all', 'SILENT: NET-NAT-HYGIENE pass')
def _():
    r = get(snat_cfg(['one', 'all']), 'NET-NAT-HYGIENE')
    return r['status'] == 'pass', (r['status'], r['evidence'][:240])


def vpn_in_cfg(peer_rule=False, deny_all=True):
    cfg = config((prule('x', app=('ssl',)).replace('srv_pub', 'any') if False else '')
                 + (rule('vpn peers in', ['outside'], ['outside'], src=('192.0.2.40',), app=('ike', 'ipsec-esp')) if peer_rule else '')
                 + (rule('deny all', ['any'], ['any']).replace('<action>allow</action>', '<action>deny</action>') if deny_all else ''))
    cfg.find('.//network').append(ET.fromstring(
        '<ike><gateway><entry name="site-b"><peer-address><ip>192.0.2.40</ip></peer-address><local-address><interface>ethernet1/1</interface>'
        '<ip>198.51.100.2/30</ip></local-address><protocol><version>ikev2</version></protocol></entry></gateway></ike>'))
    return cfg


@case('R6b an allow rule for the peer above the deny-all; no deny-all at all', 'REVIEW: named allow candidate; no default-policy allowance inferred')
def _():
    a = get(vpn_in_cfg(peer_rule=True), 'NET-VPN-INBOUND')
    b = get(vpn_in_cfg(deny_all=False), 'NET-VPN-INBOUND')
    return a['status'] == b['status'] == 'review' and 'vpn peers in [allow' in a['evidence'] and b['effective_policy'] == 'unverified', (a, b)


@case('R7 VLAN tag errors and a trunk with subinterfaces', 'FIRE: captured tag list retained; verify cause before changing either side')
def _():
    from pan_health import deep
    from pan_health.engine import Context
    cfg = config()
    l3 = cfg.find(".//network/interface/ethernet/entry[@name='ethernet1/2']/layer3")
    l3.append(ET.fromstring('<units><entry name="ethernet1/2.20"><tag>20</tag></entry><entry name="ethernet1/2.30"><tag>30</tag></entry></units>'))
    ctx = Context(ConfigSource(cfg), provided={'system': {**LSYS, 'uptime': '1 days, 0:00:00'},
                                              'counters': {'flow_rcv_dot1q_tag_err': 5_000_000, 'pkt_recv': 10 ** 8}})
    r = next(x for x in deep.counters(ctx) if x['check_id'] == 'counters.dot1q')
    st = ' '.join((r.get('advice') or {}).get('steps', []))
    return '20,30' in st and 'ethernet1/2' in st and 'before changing' in st and 'switchport trunk allowed' not in st, (r['status'], st[:200])


@case('R8 zero log counters: User-ID on, no User-ID match list; no HIP profiles', 'Zero counters do not establish generation or missing delivery; traffic sending remains observed')
def _():
    from pan_health import checks
    cfg = config()
    cfg.find(".//vsys/entry/zone/entry[@name='inside']").append(ET.fromstring('<enable-user-identification>yes</enable-user-identification>'))
    t = lambda tot: {'created': '2026/10/18 11:59:00' if tot else 'Not Available', 'forwarded': '2026/10/18 11:59:00' if tot else 'Not Available', 'total': tot}
    col = {'name': 'C1', 'ip': '192.0.2.70', 'status': 'Active', 'active': True, 'rate': 10, 'types': {'traffic': t(100), 'userid': t(0), 'hipmatch': t(0)}}
    slot = {'name': '', 'ip': 'cms0', 'status': 'Inactive', 'active': False, 'rate': 0, 'types': {'traffic': t(0)}}
    res, _ = run(ConfigSource(cfg), provided={'system': LSYS, 'logging': [col, slot]}, checks=[('logging.cloud_forwarding', 'logging', 'L', checks.log_forwarding)])
    by = {r['check_id']: r for r in res}
    c = by['logging.collector.C1']
    return c['status']=='ok' and c['evidence']['sending_observed']==['traffic'] and c['evidence']['generation']=='not established by configured feature/rule presence', (c['summary'], by['logging.cloud_forwarding']['summary'])


@case('R9 vulnerability inline analysis on an own profile, most rules on the predefined strict', 'OPERATION UNVERIFIED; known settings and unverified predefined defaults counted separately')
def _():
    from pan_health import checks
    vp = ('<vulnerability><entry name="vp-inline"><mica-engine-vulnerability-enabled><entry name="SQL Injection"><inline-policy-action>reset-both'
          '</inline-policy-action></entry></mica-engine-vulnerability-enabled></entry></vulnerability>')
    mk = lambda n, prof: rule(n, ['inside'], ['outside']).replace('<log-end>', f'<profile-setting><profiles><vulnerability><member>{prof}</member></vulnerability></profiles></profile-setting><log-end>')
    cfg = config(mk('a', 'vp-inline') + mk('b', 'strict') + mk('c', 'strict'))
    cfg.find('.//vsys/entry/profiles').append(ET.fromstring(vp))
    res, _ = run(ConfigSource(cfg), provided={'system': LSYS, 'licences': LIC('Advanced Threat Prevention', 'Threat Prevention')},
                 checks=[('licences.benchmark', 'licences', 'B', checks.licence_benchmark)])
    r = next(x for x in res if x['check_id'] == 'licences.value.advanced_threat_prevention')
    return r['evidence']['state'] == 'operation unverified' and r['evidence']['configuration_state'] == 'setting observed; settings unverified on 2 rule(s)' and 'by rule: 1 of 1' in r['summary'] and 'strict' in r['summary'], r['summary'][:400]


def bench_cfg(profs, url=False):
    """Allow rules with the given vulnerability profiles (own 'vp-inline' carries inline analysis; 'strict' is predefined)."""
    vp = ('<vulnerability><entry name="vp-inline"><mica-engine-vulnerability-enabled><entry name="SQL Injection"><inline-policy-action>reset-both'
          '</inline-policy-action></entry></mica-engine-vulnerability-enabled></entry></vulnerability>')
    mk = lambda n, prof: rule(n, ['inside'], ['outside']).replace('<log-end>', f'<profile-setting><profiles><vulnerability><member>{prof}</member></vulnerability></profiles></profile-setting><log-end>')
    cfg = config(''.join(mk(n, pr) for n, pr in profs))
    cfg.find('.//vsys/entry/profiles').append(ET.fromstring(vp))
    return cfg


def bench(cfg, *lic):
    from pan_health import checks
    res, _ = run(ConfigSource(cfg), provided={'system': LSYS, 'licences': LIC(*lic)}, checks=[('licences.benchmark', 'licences', 'B', checks.licence_benchmark)])
    return {r['check_id']: r for r in res}


@case('R11 one rule on the predefined profile + a licence not used, nothing broken', 'FIRE: unverified predefined rule is not a confirmed configuration gap')
def _():
    by = bench(bench_cfg([('users out', 'vp-inline'), ('guest out', 'strict')]), 'Advanced Threat Prevention', 'Threat Prevention', 'Advanced URL Filtering')
    b = by['licences.benchmark']
    r = by['licences.value.advanced_threat_prevention']
    return (r['evidence']['configuration_unverified_rules'] == ['guest out'] and not r['evidence']['configuration_gaps']
            and 'guest out' not in b['evidence']['partly_used_rules'].get('Advanced Threat Prevention', [])), r['summary'][:400]



@case('R11d two licences miss the same rule, two licences not used', 'FIRE (wording): unknown predefined settings are not claimed absent')
def _():
    from pan_health import checks
    lic = [{'feature': 'A', 'state': 'partly used'}]
    cfg = bench_cfg([('users out', 'vp-inline'), ('guest out', 'strict')])
    sp = ('<spyware><entry name="sp-inline"><mica-engine-spyware-enabled><entry name="HTTP Command and Control detector"><inline-policy-action>reset-both'
          '</inline-policy-action></entry></mica-engine-spyware-enabled><botnet-domains><dns-security-categories><entry name="pan-dns-sec-malware">'
          '<action>sinkhole</action></entry></dns-security-categories></botnet-domains></entry></spyware>')
    cfg.find('.//vsys/entry/profiles').append(ET.fromstring(sp))
    for e in cfg.iterfind('.//security/rules/entry'):
        pr = e.find('.//profiles')
        pr.append(ET.fromstring(f"<spyware><member>{'sp-inline' if e.get('name') == 'users out' else 'strict'}</member></spyware>"))
    by = bench(cfg, 'Advanced Threat Prevention', 'Threat Prevention', 'Advanced DNS Security', 'Advanced URL Filtering', 'Advanced WildFire License')
    b = by['licences.benchmark']
    r = by['licences.value.advanced_threat_prevention']
    return r['evidence']['configuration_unverified_rules'] == ['guest out'] and 'paid' not in b['summary'] and 'without the setting: guest out' not in b['summary'], r['summary'][:400]



@case('R12 expired warranty replaced by a valid support contract', 'SILENT (wording): next expiry is one still ahead; the warranty is named as not counted')
def _():
    from pan_health import checks
    lic = LIC('Premium', 'Threat Prevention') + [{'feature': 'Software warranty', 'expires': 'March 04, 2025', 'expires_date': '2025-03-04', 'expired': 'yes'}]
    res, _ = run(ConfigSource(config()), provided={'system': LSYS, 'licences': lic}, checks=[('licences.expiry', 'licences', 'E', checks.licences)])
    r = res[0]
    return (r['status'] == 'ok' and ' -' not in r['summary'].split('·')[0] and 'next expiry' in r['summary'] and 'in 806 days' in r['summary']
            and '1 expired row not counted: Software warranty - replaced by the support contract' in r['summary']), r['summary']


@case('R11b every rule gets the paid setting', 'OPERATION UNVERIFIED despite every rule configured')
def _():
    by = bench(bench_cfg([('users out', 'vp-inline'), ('servers out', 'vp-inline')]), 'Advanced Threat Prevention', 'Threat Prevention')
    b = by['licences.benchmark']
    return b['status'] == 'info' and 'feature-level operation and enforcement unverified' in b['summary'] and by['licences.value.advanced_threat_prevention']['evidence']['configuration_state'] == 'configured', (b['status'], b['summary'][:300], b['fix'][:200])


@case('R11c one licence limited by no decryption', 'Encrypted coverage remains unverified without enabled decrypt rules')
def _():
    by = bench(bench_cfg([('users out', 'vp-inline')]), 'Advanced Threat Prevention', 'Threat Prevention')
    s = by['licences.benchmark']['summary']
    return 'encrypted-traffic coverage unverified for 1 licence' in s and 'feature-level operation and enforcement unverified' in s, s[:300]


# 1.9.4 lessons: the drive's power counter is undated (a firewall that never had a power problem read "power is being cut"); a log type that
# is generated but not forwarded is a setting gap (partly used), not a degraded logging service ------------------------------------------
def smart(used=6, unsafe=24, cycles=36, hours=23479, media=0):
    return (f"SMART overall-health self-assessment test result: PASSED\nCritical Warning:                   0x00\nPercentage Used:                    {used}%\n"
            f"Power Cycles:                       {cycles}\nPower On Hours:                     {hours:,}\nUnsafe Shutdowns:                   {unsafe}\n"
            f"Media and Data Integrity Errors:    {media}\n")


def disk(reboot_log=None, **kw):
    from pan_health import deep
    prov = {'system': LSYS, 'smart': smart(**kw), **({'reboot_log': reboot_log} if reboot_log is not None else {})}
    res, _ = run(ConfigSource(config()), provided=prov, checks=[('system.reboots', 'system', 'R', deep.reboots), ('system.disk_health', 'system', 'D', deep.disk_health)])
    return {r['check_id']: r for r in res}


QUIET = ''.join(f"2026-0{m}-0{d} 02:00:00 SYSTEM REBOOT [UI Initiated]\n" for m, d in ((1, 5), (2, 6), (3, 7), (4, 8), (5, 9), (6, 1), (7, 2), (8, 3), (9, 4))) + \
        "2024-12-19 10:00:00 SYSTEM REBOOT [Unknown reboot]\n2025-07-03 10:00:00 SYSTEM REBOOT [Unknown reboot]\n"


@case('D1 24 unsafe shutdowns of 36 power cycles, restart history without a power restart in 12 months', 'SILENT: OK, the counter quoted as undated, never "power is being cut"')
def _():
    by = disk(QUIET)
    d = by['system.disk_health']
    return (d['status'] == 'ok' and 'power is being cut' not in d['summary'] and 'undated' in d['summary'] and 'no power-cycle restart in 12 months' in d['summary']
            and by['system.reboots']['evidence']['unplanned_12m'] == 0), (d['status'], d['summary'][:300])


@case('D1b the same counter, no restart history in the input', 'SILENT: OK - "not proof of power cuts"')
def _():
    d = disk()['system.disk_health']
    return d['status'] == 'ok' and 'not proof of power cuts' in d['summary'] and 'power is being cut' not in d['summary'], (d['status'], d['summary'][:300])


@case('D1c power-cycle restarts in the last 12 months', 'FIRE (evidence): restart intent requires review; the drive counter is quoted as supporting evidence only')
def _():
    by = disk(QUIET + "2026-08-11 03:10:00 SYSTEM REBOOT [power cycle]\n2026-09-20 04:00:00 SYSTEM REBOOT [power cycle]\n")
    d, r = by['system.disk_health'], by['system.reboots']
    return (r['status'] == 'review' and d['status'] == 'ok' and "the drive's counter agrees" in d['summary']
            and d['evidence']['power_cycle_restarts_12m'] == 2), (r['status'], d['status'], d['summary'][:300])


@case('D1d drive 85 % worn', 'FIRE: WARNING from wear (unchanged), counter low - no counter note')
def _():
    d = disk(QUIET, used=85, unsafe=1, cycles=40)['system.disk_health']
    return d['status'] == 'warn' and 'drive counter' not in d['summary'], (d['status'], d['summary'][:200])


def logbench(traffic_age_min=0):
    from pan_health import checks
    cfg = config(devcfg='<setting><logging><logging-service-forwarding><enable>yes</enable></logging-service-forwarding></logging></setting>')
    cfg.find(".//vsys/entry/zone/entry[@name='inside']").append(ET.fromstring('<enable-user-identification>yes</enable-user-identification>'))
    ts = lambda m: (_dt.datetime(2026, 10, 18, 12, 0) - _dt.timedelta(minutes=m)).strftime('%Y/%m/%d %H:%M:%S')
    t = lambda tot, m=0: {'created': ts(m) if tot else 'Not Available', 'forwarded': ts(m) if tot else 'Not Available', 'total': tot}
    col = {'name': 'C1', 'ip': '192.0.2.70', 'status': 'Active', 'active': True, 'rate': 10,
           'types': {'traffic': t(100, traffic_age_min), 'threat': t(10), 'system': t(10), 'userid': t(0)}}
    res, _ = run(ConfigSource(cfg), provided={'system': LSYS, 'logging': [col], 'licences': LIC('Logging Service')},
                 checks=[('logging.cloud_forwarding', 'logging', 'L', checks.log_forwarding), ('licences.benchmark', 'licences', 'B', checks.licence_benchmark)])
    return {r['check_id']: r for r in res}


@case('G1 cloud logging works, only the User-ID logs are not forwarded', 'Observed traffic sending; zero User-ID counter does not prove a configured generation/delivery gap')
def _():
    by = logbench()
    lic, b, cf = by['licences.value.strata_logging_service'], by['licences.benchmark'], by['logging.cloud_forwarding']
    return lic['evidence']['state']=='component checks passed' and not b['evidence']['partly_used_logs'] and 'generated but not forwarded' not in b['summary'], (lic['evidence']['state'],b['summary'],cf['summary'])


@case('G1b traffic logs 40 minutes late on the same collector', 'Older sender timestamp requires generation context; no proven service failure')
def _():
    by = logbench(traffic_age_min=40)
    lic, b = by['licences.value.strata_logging_service'], by['licences.benchmark']
    return lic['evidence']['state'] == 'operation unverified' and 'linked component warning(s)' not in b['summary'], (lic['evidence']['state'], b['summary'][:200])


@case('R4c server address covered only by the default route', 'SILENT: no wrong-zone claim (internal routes may be dynamic)')
def _():
    cfg = nat_zone_cfg('inside')
    sr = cfg.find('.//static-route')
    sr.remove(sr.find("entry[@name='to-site']"))
    r = get(cfg, 'NET-NAT-HYGIENE')
    return 'wrong zone' not in r['evidence'], (r['status'], r['evidence'][:200])


def dnat_pair(first_from):
    mk = lambda n, frm: (f'<entry name="{n}"><from>' + ''.join(f'<member>{z}</member>' for z in frm) + '</from><to><member>outside</member></to><source><member>any'
                         '</member></source><destination><member>srv_pub</member></destination><service>any</service><destination-translation>'
                         '<translated-address>srv_lan</translated-address></destination-translation></entry>')
    cfg = config(prule('srv web', app=('ssl',)), addresses=PADDR)
    cfg.find('.//vsys/entry/rulebase').append(ET.fromstring(f"<nat><rules>{mk('uturn', first_from)}{mk('inbound', ['outside'])}</rules></nat>"))
    return cfg


@case('R10 two destination NATs for one public address, the first covers the same zones', 'FIRE: NET-NAT-HYGIENE duplicate candidate')
def _():
    r = get(dnat_pair(['inside', 'outside']), 'NET-NAT-HYGIENE')
    return 'inbound (public 198.51.100.10, after uturn)' in r['evidence'], (r['status'], r['evidence'][:200])


@case('R10b the first NAT is for internal users only (U-turn from inside)', 'SILENT: not a duplicate - the zones differ')
def _():
    r = get(dnat_pair(['inside']), 'NET-NAT-HYGIENE')
    return 'second destination NAT' not in r['evidence'], (r['status'], r['evidence'][:200])


# --- neutral negatives: the new checks stay silent on a layout and names unlike the sites they were learnt on -------------------------
@case('N1 neutral: syslog profile siem-01, no cloud logging', 'REVIEW: configured destination, collector receipt unverified')
def _():
    sl = '<log-settings><syslog><entry name="siem-01"><server><entry name="a"><server>203.0.113.20</server></entry></server></entry></syslog></log-settings>'
    r = get(config(shared=sl), 'LOG-SYSLOG')
    return r['status'] == 'review' and 'siem-01' in r['evidence'], r


@case('N2 neutral: VPN on an LDAP profile with MFA and lockout', 'FIRE: GP-MFA fail (additional Factors not enforced for GP); GP-LOCKOUT pass')
def _():
    p = ('<entry name="vpn-dir"><method><ldap><server-profile>dir</server-profile></ldap></method><multi-factor-auth><mfa-enable>yes</mfa-enable>'
         '</multi-factor-auth><lockout><failed-attempts>6</failed-attempts><lockout-time>15</lockout-time></lockout></entry>')
    m_, l_, _a = gp(p, 'vpn-dir')
    return m_['status'] == 'fail' and l_['status'] == 'pass', (m_['evidence'], l_['evidence'])


@case('N3 neutral: own rule "fw-cloud-services" from a /32 interface object, Palo Alto App-IDs only', 'SILENT: not counted as a rule without profiles')
def _():
    r = rule('fw-cloud-services', ['outside'], ['outside'], src=['fw-public'], app=['paloalto-updates', 'paloalto-dns-security', 'ssl'], svc=['application-default'])
    res = get(config(r, addresses='<entry name="fw-public"><ip-netmask>198.51.100.2/32</ip-netmask></entry>'), 'POL-PROFILES')
    return res['status'] == 'pass' and 'not counted: fw-cloud-services' in res['evidence'], res


@case('N4 neutral: Quad9 + an internal resolver', 'SILENT: DNS OK, no provider warning')
def _():
    r = dns('9.9.9.9', '10.20.30.40')
    return r['status'] == 'review' and 'single point of failure' not in r['summary'], r['summary']


# --- sources: live response parser + tech support file slicer ------------------------------------------------------------------
@case('4a show predefined response -> lists', 'SILENT: parsed exactly')
def _():
    res = ET.fromstring('<response status="success"><result><url-filtering minver="8.2.0"><entry name="default"><alert><member>high-risk</member></alert>'
                        '<block><member>malware</member><member minver="8.2.0">scanning-activity</member></block></entry></url-filtering></result></response>')
    got = parse.predefined_url(res)
    return got == {'default': {'alert': ['high-risk'], 'block': ['malware', 'scanning-activity']}}, got


@case('4b predefined.xml slice across chunk borders', 'SILENT: same profiles at every chunk size')
def _():
    body = (b'<predefined><threats><x>' + b'y' * 5000 + b'</x></threats><profiles><url-filtering><entry name="default"><block><member>malware</member>'
            b'</block></entry></url-filtering></profiles><other><profiles><bad/></profiles></other></predefined>')
    outs = {n: parse.predefined_url(ET.fromstring(parse.predefined_slice(io.BytesIO(body), chunk=n))) for n in (7, 64, 5003, 1 << 20)}
    return all(v == {'default': {'block': ['malware']}} for v in outs.values()) and parse.predefined_slice(io.BytesIO(b'<a/>')) == b'', outs


# 1.9.5 lessons (19 Oct 2026, the customer A / B / C hubs): a tunnel without an IPsec SA is not down by itself (owner: "sarao was the only
# tunnel not working, the other 3 are working"); a dropped peer IKE is partly met, not met only with a DOWN tunnel; zero hits on a VPN-peer
# rule are not 'unused'; a counter at its line says so; the device certificate's renewal date; WildFire counters since the restart; URL
# risk ratings; API keys made with the deprecated algorithm -------------------------------------------------------------------------------
def tun_cfg(tunnels, deny_all=True):
    cfg = config(rule('deny all', ['any'], ['any']).replace('<action>allow</action>', '<action>deny</action>') if deny_all else '')
    gw = ''.join(f'<entry name="{g}"><peer-address><ip>{p}</ip></peer-address><local-address><interface>ethernet1/1</interface><ip>198.51.100.2/30</ip>'
                 f'</local-address><protocol><version>ikev2</version><ikev2><ike-crypto-profile>ike-{g}</ike-crypto-profile></ikev2></protocol></entry>'
                 for _, g, p, _ in tunnels)
    tn = ''.join(f'<entry name="{t}"><auto-key><ike-gateway><entry name="{g}"/></ike-gateway><ipsec-crypto-profile>ipsec-{t}</ipsec-crypto-profile>'
                 + ('<proxy-id>' + ''.join(f'<entry name="{n}"><local>{lo}</local><remote>{r}</remote></entry>' for n, lo, r in px) + '</proxy-id>' if px else '')
                 + '</auto-key></entry>' for t, g, _, px in tunnels)
    net = cfg.find('.//network')
    net.append(ET.fromstring(f'<ike><gateway>{gw}</gateway></ike>'))
    net.append(ET.fromstring(f'<tunnel><ipsec>{tn}</ipsec></tunnel>'))
    return cfg


def vev(t, eventid, desc, obj='', sev='informational'):
    return {'time': t, 'severity': sev, 'subtype': 'vpn', 'object': obj, 'eventid': eventid, 'description': desc}


def vrun(cfg, flow=None, syslog=None, ike_log=None, bp=True):
    from pan_health import checks, deep
    prov = {'system': LSYS, **({'vpn_flow': flow} if flow is not None else {}), **({'syslog': syslog} if syslog is not None else {}),
            **({'ike_log': ike_log} if ike_log is not None else {})}
    res, _ = run(ConfigSource(cfg), provided=prov, checks=[('network.vpn_tunnels', 'network', 'V', deep.vpn_tunnels)]
                 + ([('bestpractice.score', 'best-practice', 'B', checks.best_practice)] if bp else []))
    return {r['check_id']: r for r in res}


def flow(*rows):
    return [dict(name=n, tunnel=n.split(':')[0], proxy_id=n.partition(':')[2], state=s, monitor='off', local='198.51.100.2', peer=p, tunnel_if='tunnel.1') for n, s, p in rows]


T3 = [('tun-a', 'gw-a', '192.0.2.10', []), ('tun-b', 'gw-b', '192.0.2.20', []), ('tun-c', 'gw-c', '192.0.2.30', [])]
INSTALL = lambda t, ip: vev(t, 'ipsec-key-install', f'IPSec key installed. Installed SA: 198.51.100.2[500]-{ip}[500] SPI:0x1/0x2 lifetime 3600 Sec lifesize unlimited.')
HASHMM = lambda t: vev(t, 'ikev2-nego-auth-mismatch', "[gw-c]: Configured hashing algorithm 'SHA384' was not presented in the IKE proposal. Please ensure that "
                                                       'matching proposals are configured on both sides.', 'gw-c')
V3LOG = ([INSTALL('2026/10/18 11:00:00', '192.0.2.10'), INSTALL('2026/10/15 09:00:00', '192.0.2.20'), INSTALL('2026/10/10 08:00:00', '192.0.2.30')]
         + [HASHMM(f'2026/10/18 {h:02d}:30:00') for h in range(6, 12)])


@case('VT1 three tunnels: one up, one idle (no IPsec SA, no failure since its last start), one failing on a phase-1 hash mismatch',
      'FIRE: VPN tunnels FAILED for the failing one only - up / idle / DOWN, the cause named (phase 1, SHA384)')
def _():
    by = vrun(tun_cfg(T3), flow(('tun-a', 'active', '192.0.2.10'), ('tun-b', 'init', '192.0.2.20'), ('tun-c', 'init', '192.0.2.30')), V3LOG)
    v = by['network.vpn_tunnels']
    st = {r['tunnel']: r['state'] for r in v['evidence']['tunnels']}
    return (v['status'] == 'bad' and st == {'tun-a': 'up', 'tun-b': 'idle', 'tun-c': 'down'}
            and 'phase 1 (IKE): the peer does not offer SHA384' in v['summary'] and 'comes up when traffic needs it' in v['summary']
            and 'IKE Crypto > ike-gw-c' in ' '.join(v['advice']['steps'])), (v['status'], st, v['summary'][:400])


@case('VT1b NET-VPN-INBOUND: peers dropped by a deny-all, their tunnels up / idle', 'REVIEW: configured deny candidate; tunnel observations retained separately')
def _():
    by = vrun(tun_cfg(T3[:2]), flow(('tun-a', 'active', '192.0.2.10'), ('tun-b', 'init', '192.0.2.20')), V3LOG[:2])
    r = by['bestpractice.NET-VPN-INBOUND']
    return r['status'] == 'review' and 'deny all [deny' in r['summary'] and r['evidence']['effective_policy'] == 'unverified' and {x['linked_tunnel_state']['state'] for x in r['evidence']['gateway_candidates']} == {'up', 'idle'}, r


@case('VT1c NET-VPN-INBOUND: a dropped peer whose tunnel is DOWN', 'REVIEW: policy cause unverified; independent tunnel failure retained')
def _():
    by = vrun(tun_cfg(T3), flow(('tun-a', 'active', '192.0.2.10'), ('tun-b', 'init', '192.0.2.20'), ('tun-c', 'init', '192.0.2.30')), V3LOG)
    r = by['bestpractice.NET-VPN-INBOUND']
    return r['status'] == 'review' and by['network.vpn_tunnels']['status'] == 'bad' and any((x.get('linked_tunnel_state') or {}).get('status') == 'bad' for x in r['evidence']['gateway_candidates']), r


@case('VT2 an up tunnel whose peer does not answer IKEv2 (5 fallbacks to IKEv1 in 24 h); one with a single DPD event', 'FIRE: WARNING for the first only')
def _():
    log = [INSTALL('2026/10/18 11:00:00', '192.0.2.10'), INSTALL('2026/10/18 11:00:00', '192.0.2.20')] \
        + [vev(f'2026/10/18 0{h}:00:00', 'ike-generic-event', f'IKE_SA_INIT retransmission failed for gateway gw-a SN {h}, trying IKEv1.') for h in range(1, 6)] \
        + [vev('2026/10/17 16:00:00', 'ikev2-nego-ike-dpd-down', 'IKEv2 IKE SA is down determined by DPD.', 'gw-b')]
    v = vrun(tun_cfg(T3[:2]), flow(('tun-a', 'active', '192.0.2.10'), ('tun-b', 'active', '192.0.2.20')), log, bp=False)['network.vpn_tunnels']
    st = {r['tunnel']: r['status'] for r in v['evidence']['tunnels']}
    return v['status'] == 'warn' and st == {'tun-a': 'warn', 'tun-b': 'ok'} and 'did not answer IKEv2' in v['summary'], (st, v['summary'][:300])


@case('VT3 no tunnel state in the input: failures since the last start that go on; failures 3 days old with nothing since',
      'FIRE: DOWN for the first; NOT UP (warning) for the second - never DOWN on old evidence')
def _():
    log = [INSTALL('2026/10/10 08:00:00', '192.0.2.10')] + [vev(f'2026/10/18 1{h}:00:00', 'ikev2-nego-child-fail', 'IKEv2 child SA negotiation is failedreceived KE type 14, expected 20', 'gw-a') for h in range(0, 2)] \
        + [vev('2026/10/15 10:00:00', 'ike-nego-p1-fail', 'IKE phase-1 negotiation is failed as initiator, main mode. Failed SA: 198.51.100.2[500]-192.0.2.20[500] cookie:1:0. Due to timeout.')]
    v = vrun(tun_cfg(T3[:2]), None, log, bp=False)['network.vpn_tunnels']
    st = {r['tunnel']: r['state'] for r in v['evidence']['tunnels']}
    return (st == {'tun-a': 'down', 'tun-b': 'not up - last attempts failed'} and 'DH group 14 for PFS, this firewall expects group 20' in v['summary']
            and 'did not answer (IKE timed out)' in v['summary']), (st, v['summary'][:400])


@case('VT4 a tunnel never negotiated in a full log; the same with a log of warnings only', 'SILENT: INFO "not started" / OK "warnings only" - never DOWN')
def _():
    full = [vev('2026/10/01 00:00:00', 'ike-config-p1-success', 'IKE daemon configuration load phase-1 succeeded.')]
    a = vrun(tun_cfg(T3[:1]), flow(('tun-a', 'init', '192.0.2.10')), full, bp=False)['network.vpn_tunnels']
    warn_only = [{'time': '2026/10/18 10:00:00', 'severity': 'medium', 'subtype': 'general', 'object': '', 'eventid': 'general', 'description': 'x'}]
    b = vrun(tun_cfg(T3[:1]), flow(('tun-a', 'init', '192.0.2.10')), warn_only, bp=False)['network.vpn_tunnels']
    return (a['status'] == 'info' and 'not started' == a['evidence']['tunnels'][0]['state'] and b['status'] == 'ok' and 'warnings only' in b['summary']), (a['summary'][:200], b['summary'][:200])


@case('VT5 proxy-ID mismatch, the local proxy written with host bits', 'FIRE: DOWN - proxy IDs; the advice names the host bits')
def _():
    t = [('tun-p', 'gw-p', '192.0.2.50', [('p1', '10.1.1.1/24', '10.2.2.0/24')])]
    log = [vev(f'2026/10/18 11:{m:02d}:00', 'ike-nego-p2-proxy-id-bad', 'IKE phase-2 negotiation failed when processing proxy ID. cannot find matching phase-2 tunnel '
               'for received proxy ID. received local id: 10.1.1.0/24 type IPv4_subnet protocol 0 port 0, received remote id: 10.2.2.0/24 type IPv4_subnet protocol 0 port 0.', 'gw-p') for m in range(3)]
    v = vrun(tun_cfg(t), flow(('tun-p:p1', 'init', '192.0.2.50')), log, bp=False)['network.vpn_tunnels']
    st = ' '.join(v['advice']['steps'])
    return v['status'] == 'bad' and 'proxy-ID mismatch' in v['summary'] and 'has host bits set' in st and '10.1.1.0/24' in st, (v['summary'][:200], st[:300])


@case('VT6 an IKE debug line names the peer offer by number', 'FIRE (wording): "it offers AES-GCM-16" (IANA 20), gateway from the line')
def _():
    ike = "2026-10-18 11:50:00.100 +0200 [DEBUG]: {  3: }: [gw-a:77] transform ID doesn't match: ENCR my AES256-CBC[12], peer [20]\n"
    v = vrun(tun_cfg(T3[:1]), flow(('tun-a', 'init', '192.0.2.10')), [], ike_log=ike, bp=False)['network.vpn_tunnels']
    return v['status'] == 'bad' and 'does not offer AES256-CBC (encryption), which this firewall requires - it offers AES-GCM-16' in v['summary'], v['summary'][:300]


@case('VT7 no site-to-site tunnel configured', 'SILENT: INFO')
def _():
    v = vrun(config(), flow(), [], bp=False)['network.vpn_tunnels']
    return v['status'] == 'info' and 'no site-to-site' in v['summary'], v['summary']


@case('R6 deny-all above the defaults, no allow rule for the VPN peer, no tunnel state', 'REVIEW: deny candidate with no effective-policy claim')
def _():
    r = get(vpn_in_cfg(), 'NET-VPN-INBOUND')
    return r['status'] == 'review' and 'deny all [deny' in r['evidence'] and r['effective_policy'] == 'unverified' and not r['advice'].get('cli'), r


def hits_run(rules_hits):
    """rules_hits: [(name, app, dst, hits, age_days)] -> policy.rule_hits."""
    from pan_health import deep
    rs = ''.join(rule(n, ['outside'], ['outside'], app=app).replace('<destination><member>any</member></destination>', f'<destination><member>{dst}</member></destination>')
                 for n, app, dst, _, _ in rules_hits)
    cfg = vpn_in_cfg(deny_all=False)
    cfg.find('.//rulebase/security/rules').extend(ET.fromstring(f'<x>{rs}</x>'))
    for i, e in enumerate(cfg.iterfind('.//rulebase/security/rules/entry')):
        e.set('uuid', f'u{i}')
    created = lambda d: int((_dt.datetime(2026, 10, 18, 12) - _dt.timedelta(days=d)).timestamp())
    db = '\n'.join(f"u{i}|x|13|{n}|{h}|0|0|x|{created(a)}|x|x|x" for i, (n, _, _, h, a) in enumerate(rules_hits))
    res, _ = run(ConfigSource(cfg), provided={'system': LSYS, 'rule_hits': db}, checks=[('policy.rule_hits', 'policy', 'H', deep.rule_hits)])
    return res[0]


@case('H1 a VPN-peer rule (ike / ipsec-esp to the gateway address) with 0 hits next to an ordinary inbound rule with 0 hits',
      'REVIEW: both counter observations retained; owner purpose unverified')
def _():
    r = hits_run([('vpn peers in', ('ike', 'ipsec-esp'), '198.51.100.2', 0, 60), ('web in', ('web-browsing',), '198.51.100.2', 0, 60)])
    zero = [z['rule'] for z in r['evidence']['zero_hit']]
    kept = [z['rule'] for z in r['evidence']['vpn_peer_rules_kept']]
    return r['status'] == 'review' and zero == ['vpn peers in', 'web in'] and kept == ['vpn peers in'] and 'owner review' in r['summary'], (zero, kept, r['summary'][:300])


def ctr(per_day):
    from pan_health import deep
    from pan_health.engine import Context
    ctx = Context(ConfigSource(config()), provided={'system': {**LSYS, 'uptime': '1 days, 0:00:00'}, 'counters': {'flow_rcv_dot1q_tag_err': per_day, 'pkt_recv': 10 ** 10}})
    return next(x for x in deep.counters(ctx) if x['check_id'] == 'counters.dot1q')


@case('C1 a VLAN-tag error rate 1 % over / 1 % under the FAILED line, and one far from it', 'WARNING near the failure threshold; no trend claimed')
def _():
    a, b, c = ctr(1_010_000), ctr(990_000), ctr(500_000)
    return (a['status'] == 'warn' and 'at the FAILED line (1,000,000 a day, 1 % over)' in a['summary'] and b['status'] == 'warn'
            and '1 % under' in b['summary'] and a['evidence']['threshold'] == 1_000_000 and 'at the' not in c['summary']), (a['summary'][:200], b['summary'][:200], c['summary'][:120])


def devcert(days, valid='Valid', lic=None):
    from pan_health import checks
    from pan_health.engine import Context
    exp = _dt.datetime(2026, 10, 18, 12) + _dt.timedelta(days=days, hours=1)
    d = {'validity': valid, 'not_valid_after': exp.strftime('%Y/%m/%d %H:%M:%S'), 'timestamp': (exp - _dt.timedelta(days=90)).strftime('%Y/%m/%d %H:%M:%S')}
    ctx = Context(ConfigSource(config()), provided={'system': LSYS, 'device_cert': d, **({'licences': lic} if lic else {})})
    return checks.device_certificate(ctx)[0]


@case('E1 device certificate 40 / 10 / 5 days left, and an invalid one', 'OK with the renewal date; WARNING lifetime threshold (recorded cloud grants named); FAILED; FAILED')
def _():
    a, b, c, d = devcert(40), devcert(10, lic=LIC('Advanced URL Filtering')), devcert(5), devcert(40, valid='Expired')
    return (a['status'] == 'ok' and 'automatic renewal attempt from 2026-11-12' in a['summary'] and b['status'] == 'warn'
            and 'renewal outcome unverified' in b['summary'] and 'Advanced URL Filtering' in b['summary'] and c['status'] == 'bad' and d['status'] == 'bad'
            and 'Generate OTP' in ' '.join(b['advice']['steps'])), (a['summary'][:200], b['summary'][:260], c['status'], d['status'])


WFSTATS = ('Packet based counters:\n\nDP Files upload initiated: {i}\n\nDP Files upload succeeded: {s}\n\nCounters for file cancellation:\n'
           '\tCANCEL_UNSUPPORT_FILE_TYPE                   4\n\nCounters for verdict receiving:\n\tVERDICT_RCVD                                {s}\n\n'
           'Error counters:\n\tFWD_ERR_CONN_FAIL_PUB                      {e}\n\nReset counters:\n\tDP receiver reset cnt:                       1\n')


def wf(i, s, e):
    from pan_health import checks
    from pan_health.engine import Context
    w = dict(server='wildfire.paloaltonetworks.com', registered='yes', connection='enabled', licence='yes', status='Idle', files_forwarded=s, files_failed=0,
             session_upload_failed=0, queries_failed=0, queries_timed_out=0, uploads_timed_out=0)
    ctx = Context(ConfigSource(config()), provided={'system': LSYS, 'wildfire': w, 'wildfire_stats': parse.wildfire_stats(WFSTATS.format(i=i, s=s, e=e))})
    return checks.wildfire(ctx)[0]


@case('E2 device certificate not valid, a cloud licence configured; certificate fine', 'FIRE: the licence row names the device certificate as the root cause, first; SILENT when fine')
def _():
    from pan_health import checks
    def go(valid, days):
        exp = _dt.datetime(2026, 10, 18, 12) + _dt.timedelta(days=days, hours=1)
        d = {'validity': valid, 'not_valid_after': exp.strftime('%Y/%m/%d %H:%M:%S'), 'timestamp': (exp - _dt.timedelta(days=90)).strftime('%Y/%m/%d %H:%M:%S')}
        res, _ = run(ConfigSource(bench_cfg([('users out', 'vp-inline')])), provided={'system': LSYS, 'licences': LIC('Advanced Threat Prevention', 'Threat Prevention'), 'device_cert': d},
                     checks=[('system.device_certificate', 'system', 'D', checks.device_certificate), ('licences.benchmark', 'licences', 'B', checks.licence_benchmark)])
        return {r['check_id']: r for r in res}
    a = next(r for k, r in go('Expired', -3).items() if k.startswith('licences.value.') and 'Advanced Threat' in r['title'])
    b = next(r for k, r in go('Valid', 40).items() if k.startswith('licences.value.') and 'Advanced Threat' in r['title'])
    return ('depends on the device certificate (not valid) - one root cause' in a['summary'] and 'device certificate' not in b['summary']), (a['summary'][:300], b['summary'][:200])


@case('W1 WildFire works, 1,092 public-cloud connection errors since the restart; 20 uploads started and none succeeded',
      'SILENT: OK, the errors quoted as since the restart; FIRE: WARNING "no upload succeeded"')
def _():
    a, b = wf(9, 9, 1092), wf(20, 0, 3)
    live = parse.wildfire_stats(ET.fromstring(f'<response><result><member>{WFSTATS.format(i=9, s=9, e=1092)}</member></result></response>'))
    return (a['status'] == 'ok' and '1,092 public-cloud connection errors since restart; current growth unverified' in a['summary'] and b['status'] == 'warn'
            and 'no upload succeeded' in b['summary'] and live['conn_fail_pub'] == 1092 and live['uploads_succeeded'] == 9), (a['summary'][-220:], b['summary'][-120:])


@case('U1 a URL profile in use that blocks medium-risk; the same set to alert', 'REVIEW both: captured actions retained, no category-change CLI')
def _():
    r1 = rule('guests out', ['inside'], ['outside'], url='guest-web')
    a = get(config(r1, url=url_profile('guest-web', CATS4 + ['medium-risk'])), 'PRF-URL-RISK')
    b = get(config(r1, url=url_profile('guest-web', CATS4, alert=['medium-risk'])), 'PRF-URL-RISK')
    cli = ' | '.join((a.get('advice') or {}).get('cli', []))
    return a['status'] == b['status'] == 'review' and any(x['category'] == 'medium-risk' and x['actions'] == ['block'] for x in a['risk_action_observations']) and any(x['category'] == 'medium-risk' and x['actions'] == ['alert'] for x in b['risk_action_observations']) and not a['advice'].get('cli'), (a, b)


def apikeys(cert=False, line=True):
    from pan_health import deep
    from pan_health.engine import Context
    dev = '<setting><management><api><key><certificate>api-key-cert</certificate></key></api></management></setting>' if cert else ''
    sl = [{'time': '2026/10/18 09:00:00', 'severity': 'medium', 'subtype': 'general', 'object': '', 'eventid': 'general',
           'description': 'The latest API KeyGen was executed on Wed Oct 14 14:37:54 2026 with the deprecated algorithm. You are advised to configure the '
                          'more secure API key infrastructure by web interface: Setup -> Management -> Authentication Settings -> API Key Certificate.'}] if line else \
         [{'time': '2026/10/18 09:00:00', 'severity': 'medium', 'subtype': 'general', 'object': '', 'eventid': 'general', 'description': 'other'}]
    return deep.api_keys(Context(ConfigSource(config(devcfg=dev)), provided={'system': LSYS, 'syslog': sl}))[0]


@case('K1 API keys: deprecated-algorithm line without / with a key certificate; certificate and no line; neither',
      'FIRE: WARNING (date of the last key); INFO; OK; INFO')
def _():
    a, b, c, d = apikeys(), apikeys(cert=True), apikeys(cert=True, line=False), apikeys(line=False)
    return (a['status'] == 'warn' and 'the latest on Wed Oct 14 14:37:54 2026' in a['summary'] and b['status'] == 'info' and c['status'] == 'ok'
            and d['status'] == 'info'), (a['summary'][:200], b['status'], c['status'], d['status'])


@case('F1 show vpn flow - live XML and the tech support file table', 'SILENT: same rows, proxy-ID rows split into tunnel + proxy ID')
def _():
    txt = ('total IPSec tunnel shown:                                     2\n\nid    name                 state   monitor local-ip        peer-ip         tunnel-i/f  mode\n'
           '--    ----                 -----   ------- --------        -------         ----------  ----\n'
           '2     tun-a                active  off     198.51.100.2    192.0.2.10      tunnel.5    tunnel\n'
           '5     tun-b:p1             init    off     198.51.100.2    192.0.2.20      tunnel.6    tunnel\n')
    xml = ET.fromstring('<response><result><IPSec><entry><name>tun-a</name><state>active</state><mon>off</mon><localip>198.51.100.2</localip><peerip>192.0.2.10'
                        '</peerip><inner-if>tunnel.5</inner-if></entry><entry><name>tun-b:p1</name><state>init</state><mon>off</mon><localip>198.51.100.2</localip>'
                        '<peerip>192.0.2.20</peerip><inner-if>tunnel.6</inner-if></entry></IPSec></result></response>')
    a, b = parse.vpn_flow(txt), parse.vpn_flow(xml)
    return a == b and a[1]['tunnel'] == 'tun-b' and a[1]['proxy_id'] == 'p1' and a[0]['state'] == 'active', (a, b)


# --- 1.9.6: decryption readiness and internet link use (PH-111 / PH-210) ------------------------------------------------------------------
def dr(rm_hour=None, rm_day=None, kbps=757000, rx=None, tx=None, up='10 days, 0:00:00', routes='rt', rules='', ready='no', opts=None, port=1000,
       iface='ethernet1/1', extra_cfg=''):
    """One run of capacity.decryption_readiness on a synthetic input: a 1 Gbit/s internet port, 10 days up, 'show session info' at 757 Mbit/s
    (the customer C case of 19 Oct 2026) and interface counters worth ~10 Mbit/s in / 5 Mbit/s out unless given."""
    from pan_health import deep
    secs = parse.uptime_s(up)
    rx = rx if rx is not None else int(10e6 / 8 * secs)
    tx = tx if tx is not None else int(5e6 / 8 * secs)
    cores = lambda vals: {'dps': {'dp0': {str(i + 1): {'avg': list(v), 'max': [max(v) + 10] * len(v)} for i, v in enumerate(vals)}}}
    prov = {'system': {'uptime': up, 'time': 'Mon Oct 19 09:00:00 2026'}, 'iface_hw': {iface.split('.')[0]: {'mbps': port, 'state': 'up'}},
            'iface_counters': {iface: {'rx': rx, 'tx': tx}, 'ethernet1/2': {'rx': 9 * rx, 'tx': 9 * tx}},
            'session_info': {'kbps': kbps, 'pps': 90000, 'cps': 300, 'max': 1000000, 'active': 25000},
            'rm_hour': cores(rm_hour or [[3] * 24, [5] * 24]), 'rm_day': cores(rm_day or [[2] * 7, [4] * 7]),
            'ssl_setting': {'forward_proxy_ready': ready, 'inbound_proxy_ready': 'no'}}
    if routes == 'rt':
        prov['routes'] = [dict(vr='default', nexthop='198.51.100.1', flags=['A', 'S'], interface=iface, active=True)]
    elif routes is not None:
        prov['routes'] = routes
    res, _ = run(ConfigSource(config(rules=rules, vsys_extra=extra_cfg)), provided=prov, options=opts,
                 checks=[('capacity.decryption_readiness', 'capacity', 'D', deep.decryption_readiness)])
    return res[0]


DECRYPT = ('<rulebase><decryption><rules><entry name="decrypt web"><from><member>inside</member></from><to><member>outside</member></to>'
           '<action>decrypt</action><type><ssl-forward-proxy/></type></entry></rules></decryption></rulebase>')
QUICDENY = ('<entry name="no quic"><from><member>inside</member></from><to><member>outside</member></to><source><member>any</member></source>'
            '<destination><member>any</member></destination><application><member>quic</member></application><service><member>any</member></service>'
            '<action>deny</action></entry>')


@case('DR1 session-info throughput high, internet port counters low (customer C 19 Oct 2026)', 'SILENT: INFO, link ~10 / 5 Mbit/s, session info named as all interfaces')
def _():
    r = dr()
    ln = r['evidence']['internet_links'][0]
    return (r['status'] == 'info' and 9.9 < ln['avg_in_mbps'] < 10.1 and ln['pct_in'] == 1.0 and 'adds up all interfaces' in r['summary']
            and '757 Mbit/s' in r['summary'] and 'not the busy hour' in r['summary']), (r['status'], r['summary'][:400], ln)


@case('DR2 decrypt rule enabled, Forward Proxy Ready: no', 'FIRE: WARNING, the forward trust certificate named first')
def _():
    r = dr(rules=QUICDENY, extra_cfg=DECRYPT, ready='no')
    return (r['status'] == 'warn' and r['summary'].startswith('1 forward-proxy decrypt rule is enabled, but the firewall reports Forward Proxy Ready: no')
            and any('diagnose the reported readiness fault' in v for v in r['advice']['steps'])), (r['status'], r['summary'][:300], r.get('advice'))


@case('DR3 decryption references with/without a QUIC candidate', 'REVIEW: effective policy unverified in both cases')
def _():
    a, b = dr(extra_cfg=DECRYPT, ready='yes'), dr(rules=QUICDENY, extra_cfg=DECRYPT, ready='yes')
    return (a['status'] == b['status'] == 'review' and not a['evidence']['problems'] and "QUIC deny-rule candidates (application quic: rule 'no quic')" in b['summary']
            and b['evidence']['decryption']['forward_proxy_rules'] == ['decrypt web']), (a['status'], a['summary'][:200], b['status'], b['summary'][:300])


@case('DR4 dataplane busiest hour 70 % -> WARNING; one core at 100 % for a minute with low averages stays INFO', 'FIRE: WARNING; SILENT: INFO')
def _():
    a = dr(rm_hour=[[70] * 24, [72] * 24])
    b = dr(rm_hour=[[1] * 23 + [4], [90] * 1 + [2] * 23])   # max = avg + 10 -> a 100 % single-core peak in evidence, averages low
    return (a['status'] == 'warn' and 'the dataplane is already busy (71 % at the busiest hour)' in a['summary'] and b['status'] == 'info'
            and b['evidence']['dataplane']['busiest_hour_pct'] < 60), (a['status'], a['summary'][:200], b['status'], b['evidence']['dataplane'])


@case('DR5 contracted rate given (100 Mbit/s on a 1 Gbit/s port) - link average 60 % -> WARNING; same counters, port only -> INFO', 'FIRE: WARNING; SILENT: INFO')
def _():
    secs = parse.uptime_s('10 days, 0:00:00')
    rx = int(60e6 / 8 * secs)
    a, b = dr(rx=rx, opts={'link_rate_mbps': {'ethernet1/1': 100}}), dr(rx=rx)
    return (a['status'] == 'warn' and 'contracted 100 Mbit/s, given; port 1 Gbit/s' in a['summary'] and 'default-route interface ethernet1/1 is busy: 60 %' in a['summary']
            and b['status'] == 'info' and b['evidence']['internet_links'][0]['pct_in'] == 6.0), (a['summary'][:300], b['status'], b['evidence']['internet_links'])


@case('DR6 default route through a tunnel', 'SILENT: INFO, the link under the tunnel not named, no percentage')
def _():
    r = dr(iface='tunnel.1', routes=[dict(vr='default', nexthop='', flags=['A', 'S'], interface='tunnel.1', active=True)])
    return (r['status'] == 'info' and 'default route through tunnel.1' in r['summary'] and 'pct_in' not in r['evidence']['internet_links'][0]), (r['summary'][:300], r['evidence']['internet_links'])


@case('DR7 no runtime routing table -> the configured static default route; a route with only a next hop gets the interface of its subnet', 'SILENT: route_basis = configuration')
def _():
    from pan_health import deep
    r = dr(routes=None)
    cfg = config()
    cfg.find('.//static-route/entry').remove(cfg.find('.//static-route/entry/interface'))
    nh = deep._config_default_routes(cfg)
    return (r['evidence']['route_basis'] == 'configured static default route' and r['evidence']['internet_links'][0]['interface'] == 'ethernet1/1'
            and nh and nh[0]['interface'] == 'ethernet1/1'), (r['evidence']['route_basis'], r['evidence']['internet_links'], nh)


@case('DR8 parsers - live XML and the tech support file text give the same rows', 'SILENT: routes, port speeds, counters, session info, resource monitor, ssl setting equal')
def _():
    rt_t = ('VIRTUAL ROUTER: vr1 (id 1)\n  ==========\ndestination      nexthop        metric flags      age   interface          next-AS\n'
            '0.0.0.0/0        198.51.100.1   10     A S              ethernet1/1\n10.0.0.0/24      10.0.0.1       0      A C              ethernet1/2\n')
    rt_x = ET.fromstring('<response><result><entry><virtual-router>vr1</virtual-router><destination>0.0.0.0/0</destination><nexthop>198.51.100.1</nexthop>'
                         '<flags>A S   </flags><interface>ethernet1/1</interface></entry><entry><virtual-router>vr1</virtual-router><destination>10.0.0.0/24'
                         '</destination><nexthop>10.0.0.1</nexthop><flags>A C</flags><interface>ethernet1/2</interface></entry></result></response>')
    hw_t = ('name                    id    speed/duplex/state            mac address\n----\nethernet1/1             16    1000/full/up                  00:00:00:00:00:01\n'
            'ethernet1/3             18    ukn/ukn/down((autoneg))       00:00:00:00:00:03\n\ntotal configured logical interfaces: 2\n')
    hw_x = ET.fromstring('<response><result><hw><entry><name>ethernet1/1</name><speed>1000</speed><state>up</state></entry><entry><name>ethernet1/3</name>'
                         '<speed>ukn</speed><state>down</state></entry></hw></result></response>')
    ct_t = ('Hardware interface counters:\n\nInterface: ethernet1/1\n----\nbytes received                           900\nbytes transmitted                        800\n\n'
            'Logical interface counters:\n\nInterface: ethernet1/1\nLogical interface counters read from CPU:\nbytes received                           1000\n'
            'bytes transmitted                        2000\n\nInterface: ethernet1/1.5\nLogical interface counters read from CPU:\nbytes received   30\nbytes transmitted   40\n')
    ct_x = ET.fromstring('<response><result><hw><entry><name>ethernet1/1</name><ibytes>900</ibytes><obytes>800</obytes></entry></hw><ifnet><ifnet><entry>'
                         '<name>ethernet1/1</name><ibytes>1000</ibytes><obytes>2000</obytes></entry><entry><name>ethernet1/1.5</name><ibytes>30</ibytes>'
                         '<obytes>40</obytes></entry></ifnet></ifnet></result></response>')
    si_t = ('Number of sessions supported:                    944998\nNumber of allocated sessions:                    3790\nPacket rate:                                     4372/s\n'
            'Throughput:                                      27847 kbps\nNew connection establish rate:                   26 cps\n')
    si_x = ET.fromstring('<response><result><cps>26</cps><kbps>27847</kbps><num-active>3790</num-active><num-max>944998</num-max><pps>4372</pps></result></response>')
    rm_t = ('CPU load (%) during last 24 hours:\ncore    0       1       2   \n     avg max avg max avg max\n       *   *   1  10   0   0\n       *   *   3  30   0   0\n\n'
            'Resource utilization (%) during last 24 hours:\n')
    rm_x = ET.fromstring('<response><result><resource-monitor><data-processors><dp0><hour><cpu-load-average><entry><coreid>0</coreid><value>0,0</value></entry>'
                         '<entry><coreid>1</coreid><value>1,3</value></entry><entry><coreid>2</coreid><value>0,0</value></entry></cpu-load-average><cpu-load-maximum>'
                         '<entry><coreid>0</coreid><value>0,0</value></entry><entry><coreid>1</coreid><value>10,30</value></entry><entry><coreid>2</coreid><value>0,0</value>'
                         '</entry></cpu-load-maximum></hour></dp0></data-processors></resource-monitor></result></response>')
    ss_t = 'vsys                          : vsys1\nForward Proxy Ready           : yes\nInbound Proxy Ready           : no\n'
    ss_x = ET.fromstring(f'<response><result><member>{ss_t}</member></result></response>')
    pairs = [(parse.default_routes(rt_t), parse.default_routes(rt_x)), (parse.iface_speeds(hw_t), parse.iface_speeds(hw_x)),
             (parse.iface_counters(ct_t), parse.iface_counters(ct_x)), (parse.session_info(si_t), parse.session_info(si_x)),
             (parse.resource_monitor(rm_t, 'hour'), parse.resource_monitor(rm_x, 'hour')), (parse.ssl_setting(ss_t), parse.ssl_setting(ss_x))]
    want = (pairs[0][0][0]['interface'] == 'ethernet1/1' and len(pairs[0][0]) == 1 and pairs[1][0]['ethernet1/3']['mbps'] is None
            and pairs[2][0]['ethernet1/1'] == {'rx': 1000, 'tx': 2000} and pairs[4][0] == {'dps': {'dp0': {'1': {'avg': [1, 3], 'max': [10, 30]}}}}
            and pairs[5][0]['forward_proxy_ready'] == 'yes')
    return want and all(a == b for a, b in pairs), pairs


@case('DR9 QUIC/unknown-udp and UDP-service references remain policy candidates', 'REVIEW: no inferred blocking or bypass')
def _():
    unk = rule('guests out', ['inside'], ['outside'], app=('web-browsing', 'unknown-udp'))
    udp = ('<entry name="no udp web"><from><member>inside</member></from><to><member>outside</member></to><source><member>any</member></source>'
           '<destination><member>any</member></destination><application><member>any</member></application><service><member>udp-web</member></service>'
           '<action>deny</action></entry>')
    svc = '<service><entry name="udp-web"><protocol><udp><port>80,443</port></udp></protocol></entry></service>'
    a = dr(rules=QUICDENY + unk, extra_cfg=DECRYPT, ready='yes')
    b = dr(rules=udp + QUICDENY + unk, extra_cfg=DECRYPT + svc, ready='yes')
    return (a['status'] == b['status'] == 'review' and "unknown-udp allow references: 'guests out'" in a['summary']
            and b['evidence']['decryption']['effective_policy'] == 'unverified' and "UDP 443: rule 'no udp web'" in b['summary']), (a['status'], a['summary'][:300], b['status'], b['summary'][-300:])


@case('DR10 a firewall restarted 22 minutes before the file', 'SILENT: "since the restart 22 minutes ago", "a short sample" - never "0 hours" or "nights included"')
def _():
    r = dr(up='0 days, 0:22:22')
    return ('since the restart 22 minutes ago' in r['summary'] and 'a short sample since the restart' in r['summary']
            and 'nights included' not in r['summary']), r['summary'][:400]


# --- 1.9.6: traffic past the inspection - unknown-udp / unknown-tcp (PH-211), DNS over HTTPS (PH-212) ---------------------------------
APPGRP = '<application-group><entry name="guest apps"><members><member>web-browsing</member><member>unknown-udp</member><member>dns-over-https</member></members></entry></application-group>'


@case('X1 POL-UNKNOWN-APPS: internet allow rule lists unknown-udp (a QUIC deny exists, no UDP 443 deny); through a group; none', 'FIRE: explicit candidate (also via group); no effective-policy claim or deletion CLI; bounded negative scan')
def _():
    a = get(config(QUICDENY + rule('guests out', ['inside'], ['outside'], app=('web-browsing', 'unknown-udp'))), 'POL-UNKNOWN-APPS')
    b = get(config(rule('guests out', ['inside'], ['outside'], app=('guest apps',)), vsys_extra=APPGRP), 'POL-UNKNOWN-APPS')
    c = get(config(QUICDENY + rule('staff out', ['inside'], ['outside'], app=('web-browsing', 'ssl'))), 'POL-UNKNOWN-APPS')
    d = get(config(rule('guests in', ['outside'], ['inside'], app=('unknown-udp',))), 'POL-UNKNOWN-APPS')   # inbound: not this check's question
    return (a['status'] == 'partial' and a['candidate_rules'][0]['applications'] == ['unknown-udp']
            and not a['advice'].get('cli') and 'effective allowance and inspection are unverified' in a['evidence']
            and b['status'] == 'partial' and b['candidate_rules'][0]['groups'] == ['guest apps']
            and not b['advice'].get('cli') and c['status'] == 'pass' and d['status'] == 'pass'), (a,b,c,d)



@case('X2 PRF-DNS-DOH: dns-over-https allowed to the internet; through a group; URL profile blocks encrypted-dns; not listed', 'FIRE: partly met (x2); SILENT: met (x2)')
def _():
    a = get(config(rule('guests out', ['inside'], ['outside'], app=('web-browsing', 'dns-over-https'))), 'PRF-DNS-DOH')
    b = get(config(rule('guests out', ['inside'], ['outside'], app=('guest apps',)), vsys_extra=APPGRP), 'PRF-DNS-DOH')
    c = get(config(rule('guests out', ['inside'], ['outside'], app=('web-browsing', 'dns-over-https'), url='guest-url'),
                   url=url_profile('guest-url', ['encrypted-dns'] + CATS4)), 'PRF-DNS-DOH')
    d = get(config(rule('staff out', ['inside'], ['outside'], app=('web-browsing', 'dns'))), 'PRF-DNS-DOH')
    return (a['status'] == 'partial' and a['candidate_rules'][0]['applications'] == ['dns-over-https']
            and not a['advice'].get('cli') and b['status'] == 'partial' and b['candidate_rules'][0]['groups'] == ['guest apps']
            and not b['advice'].get('cli') and c['status'] == 'pass' and d['status'] == 'pass'), (a,b,c,d)




@case('CC1 cloud client connected + Ready with last err "code = Aborted desc = stream closed" (PH-214); same error not connected; Unauthenticated while connected',
      'SILENT: OK, "recovered from a transient error"; FIRE: FAILED; FIRE: WARNING')
def _():
    from pan_health import checks
    def one(conn, err, state='Ready (3)'):
        cl = [dict(name='ADNS', server='dns.service.paloaltonetworks.com:443', connection=conn, state=state, last_error=err, pool_state='Ready (3)',
                   last_update='2026-10-19 12:33:01', last_retry='', last_pool_close='', cert_valid='true', key_valid='true', proxy='false')]
        res, _ = run(ConfigSource(config()), provided={'system': {**LSYS, 'uptime': '20 days, 0:00:00'}, 'ctd': cl, 'licences': []},
                     checks=[('cloud.clients', 'cloud', 'C', checks.cloud_clients)])
        return res[0]
    a = one('connected', 'rpc error: code = Aborted desc = stream closed')
    b = one('disconnected', 'rpc error: code = Aborted desc = stream closed', state='Init (0)')
    c = one('connected', 'rpc error: code = Unauthenticated desc = bad certificate')
    return (a['status'] == 'ok' and 'recovered from a transient error' in a['summary'] and b['status'] == 'bad' and c['status'] == 'warn'), \
        (a['status'], a['summary'][:200], b['status'], c['status'])


def field_licences(gp=False, gateway=False):
    from pan_health.checks import licence_benchmark
    from pan_health.engine import Context
    extra='<global-protect><global-protect-gateway><entry name="test-gateway"/></global-protect-gateway></global-protect>' if gateway else ''
    ctx=Context(ConfigSource(config(vsys_extra=extra)),provided={'system':LSYS,'licences':LIC('Threat Prevention', *(['GlobalProtect Gateway'] if gp else []))})
    ctx.results=[]
    return licence_benchmark(ctx)


@case('FR1 no GP subscription and no gateway', 'Local record absent; commercial entitlement unknown; excluded from benchmark')
def _():
    rows=field_licences()
    gp=next(r for r in rows if r['evidence'].get('registry_id')=='globalprotect')
    return (gp['status']=='info' and gp['evidence']['licensed'] is None and gp['evidence']['licence_status']=='not found in file'
            and gp['evidence']['gateway_configured'] is False and gp['evidence']['operation']=='not assessed'
            and 'GlobalProtect' not in str(rows[0]['evidence']['tally'])), gp


@case('FR2 GP licensed, gateway configured, client-dependent paid use absent from config', 'Valid entitlement; paid configuration and operation unverified')
def _():
    gp=next(r for r in field_licences(True,True) if r['evidence'].get('registry_id')=='globalprotect')
    e=gp['evidence']
    return e['licence_status']=='valid' and e['gateway_configured'] is True and 'unverified' in e['configuration_state'] and e['operation']=='unverified',e


@case('FR5 repeated old power cycles', 'REVIEW history; no recent power-fault claim')
def _():
    from pan_health import deep
    from pan_health.engine import Context
    ctx=Context(ConfigSource(config()),provided={'system':LSYS,'reboot_log':''.join(f'2025-11-{day:02d} 12:00:00 SYSTEM REBOOT [power cycle]\n' for day in range(1,7))})
    r=deep.reboots(ctx)[0]
    return r['status']=='review' and r['evidence']['temporal_state']=='historical' and r['evidence']['unplanned_90d']==0,r


def main():
    res = []
    for name, expect, fn in CASES:
        try:
            ok, got = fn()
        except Exception as e:   # noqa: BLE001 - a crash is a failed case, reported like the others
            ok, got = False, f'crashed: {type(e).__name__}: {e}'
        res.append(dict(case=name, expected=expect, ok=bool(ok), got=got if not ok else ''))
    if '--json' in sys.argv:
        print(json.dumps(res, indent=1, default=str))
    else:
        for r in res:
            print(f"{'OK  ' if r['ok'] else 'FAIL'} {r['case']} - expected {r['expected']}" + (f"\n     got: {str(r['got'])[:600]}" if not r['ok'] else ''))
    bad = sum(not r['ok'] for r in res)
    if '--json' not in sys.argv:
        print(f"fixture cases: {len(res) - bad}/{len(res)} as expected" + (f' - {bad} FAILED' if bad else ''))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
