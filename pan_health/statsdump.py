"""Offline source: a PAN-OS stats dump (Device > Support > Generate Stats Dump File) - a small tar.gz of 7-day summary reports.

Tolerant by design (the XML layout is not public): every XML member becomes a table of records - the most frequent repeating element
with fields from its children and attributes - and pan_health.activity finds the columns through statsdump_fields.json. describe()
returns a privacy-safe STRUCTURE MAP (file names, record tags, field names, counts; never values) so the reader can be tuned from real
files without keeping them (17 Oct 2026). Reads members in memory with size and count caps; never extracts to disk.
"""
import collections
import datetime as dt
import re
import tarfile
import xml.etree.ElementTree as ET

from pan_health.engine import NotAvailable
from pan_health import safety
from pan_health.ingest import InputMasker

MAX_MEMBER = 64 * 1024 * 1024
MAX_MEMBERS = 5000
MAX_ROWS = 200000
DATEISH = re.compile(r'^(start|end|from|to|period|time|date|generated|duration|days?|.*-time|.*_time|.*date)$', re.I)


def report_date(value):
    value = str(value or '').strip()
    for fmt in ('%Y/%m/%d %H:%M:%S', '%Y-%m-%d %H:%M:%S', '%Y/%m/%d', '%Y-%m-%d'):
        try:
            return dt.datetime.strptime(value, fmt)
        except ValueError:
            pass
    try:
        return dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        return None


def looks_like(names):
    """A stats dump: report XML files and / or show_system_info.txt, and no tech-support CLI dump."""
    low = [n.lower() for n in names]
    return any(n.endswith('report.xml') or n.endswith('show_system_info.txt') or '/reports/' in n for n in low) and \
        not any(re.search(r'tmp/cli/techsupport_.*\.txt$', n) for n in low)


def _records(root):
    """The repeating record element: the tag that occurs most often among elements that have children or attributes."""
    # A one-row report ties with its attributed <result> wrapper. Prefer the
    # known PAN-OS row location before using the generic layout fallback.
    entries = root.findall('./result/entry') or root.findall('./entry')
    if entries:
        return 'entry', entries
    cnt = collections.Counter(e.tag for e in root.iter() if e is not root and (len(e) or e.attrib))
    if not cnt:
        return '', []
    tag = cnt.most_common(1)[0][0]
    return tag, [e for e in root.iter(tag)]


def _row(e):
    r = {k: v for k, v in e.attrib.items()}
    for c in e:
        if len(c) == 0:
            r.setdefault(c.tag, (c.text or '').strip())
    return r


class StatsDumpSource:
    kind = 'stats dump'

    def __init__(self, path, masker=None):
        self.masker = masker or InputMasker()
        self.calls, self.inventory, self.tables, self.structure, self.window, self.sysinfo = [], [], {}, [], {}, {}
        self.budget = safety.Budget()
        with safety.archive(path, self.budget) as (tf, budget):
            for m in safety.members(tf, budget, MAX_MEMBERS):
                if not m.isfile():
                    continue
                safe_name = self.masker.text(m.name)
                self.inventory.append((safe_name, m.size))
                low = m.name.lower()
                if low.endswith('show_system_info.txt'):
                    self.sysinfo = self._kv(self.masker.bytes(safety.read_member(tf, m, budget, MAX_MEMBER)).decode('utf-8'))
                elif low.endswith('.xml'):
                    self._table(safe_name, safety.read_member(tf, m, budget, MAX_MEMBER))
        rows = sum(len(v) for v in self.tables.values())
        self.window.setdefault('files', len(self.inventory))
        self.window.setdefault('rows', rows)

    @staticmethod
    def _kv(text):
        d = {}
        for line in text.splitlines():
            m = re.match(r'^\s*([A-Za-z][\w .-]{1,40}?)\s*:\s(.*)$', line)
            if m:
                d.setdefault(re.sub(r'\s+', '-', m.group(1).strip().lower()), m.group(2).strip())
        return d

    def _table(self, name, data):
        base = re.sub(r'\.xml$', '', name.rsplit('/', 1)[-1], flags=re.I)
        if '/statsv2/' in '/' + name.lower():      # two report sets share file names: statsv2 = per rule / zone / action detail
            base = 'statsv2/' + base
        try:
            root = self.masker.tree(safety.xml(data), copy_root=False)
        except ET.ParseError as e:
            raise ValueError('a stats-dump XML member is malformed; analysis stopped') from e
        tag, recs = _records(root)
        if len(recs) > MAX_ROWS:
            raise safety.InputLimit('stats table row limit exceeded; processing is incomplete')
        rows = [_row(e) for e in recs]
        flds = collections.Counter(k for r in rows[:500] for k in r)
        numeric = {k for k in flds if all(re.fullmatch(r'-?[\d.,]+', str(r.get(k, '0')) or '0') for r in rows[:200] if k in r)}
        self.structure.append(dict(file=name, size=len(data), root=root.tag, root_attributes=sorted(root.attrib)[:20], record=tag, records=len(recs),
                                   fields=[f"{k}{' (number)' if k in numeric else ''}" for k, _ in flds.most_common(40)]))
        # PAN-OS exports put dates on <result>, not necessarily on <report>.
        # Keep periods per table: these exports are generated a little apart.
        attrs = dict(root.attrib)
        if len(root.findall('./result')) > 1:
            raise ValueError('multiple stats result sets require separate assessments')
        for child in root.findall('./result'):
            attrs.update(child.attrib)
        dates = {k: str(v)[:80] for k, v in attrs.items()
                 if DATEISH.match(k) or k in ('generated-at', 'timezone', 'tz')}
        self.window.setdefault('table_periods', {})[base] = dates
        self.window.setdefault('table_quality', {})[base] = {
            k: str(attrs[k])[:40] for k in ('rows-added', 'rows-dropped', 'unique-keys', 'max-report-keys', 'topn', 'topm') if k in attrs}
        starts = sorted({p.get('start') for p in self.window['table_periods'].values() if p.get('start')})
        ends = sorted({p.get('end') for p in self.window['table_periods'].values() if p.get('end')})
        if starts and ends:
            self.window['period'] = f'{starts[0]} to {ends[-1]} (table windows vary; firewall-local timestamps unless an offset is stated)'
        if base in self.tables:
            raise ValueError('duplicate stats table; multi-device dumps require separate assessments')
        self.tables[base] = rows

    def describe(self):
        return dict(members=len(self.inventory), unpacked_size=sum(s for _, s in self.inventory), config='', cli_files=[],
                    cli_sections=[], structure=self.structure, files=[n for n, _ in self.inventory][:200], processing=self.budget.describe(), credential_masking=self.masker.describe())

    def generated_at(self):
        """End of the report period stated in the file (the dump is made at that time), else nothing."""
        periods = list(self.window.get('table_periods', {}).values())
        pf = self.window.get('period_fields', {})
        if periods:
            pf = {'end': max((p.get('end', '') for p in periods), default='')}
        for k in ('end', 'to', 'end-time', 'end_time', 'endtime'):
            parsed = report_date(pf.get(k))
            if parsed:
                return parsed, 'end of the report period in the file'
        return None, ''

    def evidence(self, name, tables=()):
        selected = list(tables) or list(self.tables) if name in ('sd_tables', 'sd_window') else []
        return {'source':self.kind, 'key':name,
                'tables':[{'table':table, 'member':next((x['file'] for x in self.structure if
                    ('statsv2/' if '/statsv2/' in '/'+x['file'].lower() else '') + x['file'].rsplit('/',1)[-1].removesuffix('.xml') == table), ''),
                    'period':self.window.get('table_periods', {}).get(table, {}),
                    'quality':self.window.get('table_quality', {}).get(table, {})} for table in selected]}

    def get(self, name):
        if name == 'system':
            if not self.sysinfo.get('hostname') and not self.sysinfo.get('serial'):
                raise NotAvailable('system')
            return self.sysinfo
        if name == 'sd_tables':
            if not self.tables:
                raise NotAvailable('report tables')
            return self.tables
        if name == 'sd_window':
            return self.window
        raise NotAvailable(name)

    def config(self):
        raise NotAvailable('config (a stats dump holds no configuration)')
