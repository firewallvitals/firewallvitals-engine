"""Output masking, applied after evaluation; not input rewriting or anonymisation.

Policy: URL userinfo for explicit schemes/protocol-relative URLs, reviewed secret
query/fragment names (including encoded names), up to three encoded URL layers,
explicit scalar credential fields, private-key PEMs and credential XML elements.
Dynamic mapping keys are masked too; collisions retain both entries with a
deterministic `` [redacted key N]`` suffix. Ordinary names/metrics remain intact.
"""
import re
from urllib.parse import quote, unquote

MASK = '[REDACTED]'
SECRET_NAMES = frozenset(('password', 'passwd', 'pwd', 'passphrase', 'secret', 'token',
                         'accesstoken', 'refreshtoken', 'idtoken', 'apikey', 'privatekey',
                         'clientsecret', 'authorization', 'cookie', 'credential',
                         'credentials', 'passwordhash', 'phash', 'bindpassword', 'bindpasswd', 'ldappassword',
                         'radiussecret', 'sharedsecret', 'presharedkey', 'presharedsecret',
                         'authpassword', 'authpwd', 'authenticationpassword', 'authenticationkey',
                         'privpassword', 'privpwd', 'privacypassword', 'privacykey',
                         'snmpcommunitystring', 'snmpcommunity', 'community', 'keypassword', 'keypass', 'keytab'))
QUERY_NAMES = SECRET_NAMES | frozenset(('signature', 'sig', 'xamzsignature', 'xgoogsignature', 'key'))
URL_AUTHORITY = re.compile(r'(?P<prefix>(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*://|(?<![:/])//)(?P<authority>[^\s/<>"\'`?#\\]+)', re.I)
PARAM = re.compile(r'(?P<sep>\?|&amp;|&#0*38;|&#x0*26;|&|;|#)(?P<name>[^=\s&#?;<>"\']+)=(?P<value>[^&;\s#<>"\']*)', re.I)
ENCODED_URL = re.compile(r'(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*%(?:25){0,2}3a%(?:25){0,2}2f%(?:25){0,2}2f[^\s<>"\'`&?#;]*', re.I)
PRIVATE_KEY = re.compile(r'-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-]*PRIVATE KEY-----|$)', re.I)
FIELD_PATTERN = r'(?:password|passwd|pwd|passphrase|secret|phash|password[-_]?hash|api[-_]?key|private[-_]?key|client[-_]?secret|access[-_]?token|refresh[-_]?token|id[-_]?token|token|bind[-_]?(?:password|passwd)|ldap[-_]?password|radius[-_]?secret|shared[-_]?secret|pre[-_]?shared[-_]?(?:key|secret)|auth[-_]?(?:password|pwd)|authentication[-_]?(?:password|key)|priv[-_]?(?:password|pwd)|privacy[-_]?(?:password|key)|snmp[-_]?community(?:[-_]?string)?|community|key[-_]?(?:password|pass|tab))'
XML_SECRET = re.compile(r'(<(?P<tag>(?:[a-z0-9_-]+:)?' + FIELD_PATTERN + r')(?:\s[^>]*?)?>)[\s\S]*?(</(?P=tag)\s*>)', re.I)
AUTH_HEADER = re.compile(r'(\b(?:Proxy-)?Authorization[ \t]*:[ \t]*(?:[a-z][a-z0-9_-]*[ \t]+)?)([^\r\n<>]+)', re.I)
ASSIGNMENT = re.compile(r'(?<![^\s{,(])(["\']?' + FIELD_PATTERN + r'["\']?\s*[:=]\s*)("[^"\r\n]*"|\'[^\'\r\n]*\'|[^\s;&<>"\',]+)', re.I)
LABELLED_SECRET = re.compile(r'(^[ \t]*(?P<field>' + FIELD_PATTERN + r')[ \t]*:[ \t]*)([^\r\n<>]+)', re.I | re.M)


COOKIE_HEADER = re.compile(r'(^[ \t]*(?:Set-Cookie|Cookie)[ \t]*:[ \t]*)([^\r\n<>]+)', re.I | re.M)
SET_SECRET = re.compile(r'(^\s*(?:(?:[\w.@()-]+)?>\s*)?set\s+[^\r\n]{0,600}?\s+(?P<field>' + FIELD_PATTERN + r')\s+)([^\r\n]+)', re.I | re.M)


def _decoded(value):
    for _ in range(3):
        decoded = unquote(value, errors='replace')
        if decoded == value:
            break
        value = decoded
    return value


def secret_name(value, query=False):
    s = value if isinstance(value, str) else str(value)
    if '%' not in s and '-' not in s and '_' not in s:
        return s.lower() in (QUERY_NAMES if query else SECRET_NAMES)
    return re.sub(r'[-_]', '', _decoded(s)).lower() in (QUERY_NAMES if query else SECRET_NAMES)


def redact_text(value, _depth=0, _replace=None):
    if not isinstance(value, str) or not value:
        return value
    if not (':' in value or '=' in value or '<' in value or '%' in value or '//' in value or '-----' in value or (len(value) >= 6 and 'set' in value.lower())):
        return value

    replace = _replace or (lambda text, field: MASK)

    def encoded(match):
        original = match.group(0)
        decoded, layers = original, 0
        while layers < 3 and re.match(r'^[a-z][a-z0-9+.-]*%(?:25){0,2}3a', decoded, re.I):
            decoded = unquote(decoded, errors='replace')
            layers += 1
        masked = redact_text(decoded, _depth + 1, _replace) if _depth < 4 else decoded
        if masked == decoded:
            return original
        for _ in range(layers):
            masked = quote(masked, safe='')
        return masked

    if '-----' in value:
        value = PRIVATE_KEY.sub(lambda m: replace(m.group(0), 'privatekeypem') if _replace else '[PRIVATE KEY REDACTED]', value)
    if '<' in value:
        value = XML_SECRET.sub(lambda m: m.group(1) + replace(m.group(0)[len(m.group(1)):-len(m.group(3))], m.group('tag').split(':')[-1]) + m.group(3), value)
    if ':' in value:
        value = AUTH_HEADER.sub(lambda m: m.group(1) + replace(m.group(2), 'authorization'), value)
        value = COOKIE_HEADER.sub(lambda m: m.group(1) + replace(m.group(2), 'cookie'), value)
    if len(value) >= 6 and 'set' in value.lower():
        value = SET_SECRET.sub(lambda m: m.group(1) + replace(m.group(3), m.group('field')), value)
    if ':' in value:
        value = LABELLED_SECRET.sub(lambda m: m.group(1) + replace(m.group(3), m.group('field')), value)
    if ':' in value or '=' in value:
        def assignment(m):
            prefix, text = m.groups()
            quoted = len(text) > 1 and text[0] in ('\"', "'") and text[-1] == text[0]
            name = re.split(r'[:=]', prefix, maxsplit=1)[0].strip().strip("\"'")
            masked = replace(text[1:-1] if quoted else text, name)
            return prefix + (text[0] + masked + text[-1] if quoted else masked)
        value = ASSIGNMENT.sub(assignment, value)
    if _depth < 4 and '%' in value:
        value = ENCODED_URL.sub(encoded, value)

    if '//' in value:
        def authority(match):
            text = match.group('authority')
            return match.group('prefix') + (replace(text.rsplit('@', 1)[0], 'userinfo') + '@' + text.rsplit('@', 1)[1] if '@' in text else text)
        value = URL_AUTHORITY.sub(authority, value)

    if '=' in value:
        def parameter(match):
            text = match.group('value')
            if secret_name(match.group('name'), query=True):
                text = replace(text, 'query:' + match.group('name')) if text else ''
            elif _depth < 4 and ('://' in text or '%3a' in text.lower() or '%253a' in text.lower()):
                text = redact_text(text, _depth + 1, _replace)
            return match.group('sep') + match.group('name') + '=' + text
        return PARAM.sub(parameter, value)

    return value


def redact(value, key=''):
    """Return a masked copy. Never mutate source input, verdicts or saved files."""
    if secret_name(key) and isinstance(value, (str, int, float)) and not isinstance(value, bool) and value != '':
        return MASK
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    if isinstance(value, dict):
        out = {}
        for name, item in value.items():
            masked_name = redact_text(name) if isinstance(name, str) else name
            candidate, number = masked_name, 2
            while candidate in out:
                candidate = f'{masked_name} [redacted key {number}]'
                number += 1
            out[candidate] = redact(item, name)
        return out
    return value
