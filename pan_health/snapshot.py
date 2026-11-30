"""Immutable report guidance and reproducible analysis version metadata."""
import copy
import hashlib
import json
import pkgutil
from .redaction import redact

SCHEMA_VERSION = 2
DATA_FILES = ('advice.json', 'endpoints.json', 'licences.json', 'platforms.json', 'predefined.json',
              'statsdump_fields.json', 'syslog_rules.json', 'versions.json')


def base_id(row):
    return row.get('base_check_id') or row.get('check_id', '').split('@@', 1)[0]


REVIEW_PREFIXES = ('review', 'confirm', 'verify', 'check', 'compare', 'inspect', 'determine', 'decide', 'establish', 'assess', 'collect', 'measure')


def collection_plan(row):
    """Explicit read-only plans for new UNKNOWN findings, independent of corrective templates."""
    cid, evidence = base_id(row), row.get('evidence') or {}
    reasons = []
    for key in ('profile_assessment', 'crypto_assessment'):
        unresolved = (evidence.get(key) or {}).get('unresolved') or {}
        reasons += [f'{name}: {reason}' for name, reason in unresolved.items()] if isinstance(unresolved, dict) else list(unresolved)
    missing = (evidence.get('cleanup_assessment') or {}).get('missing') or []
    if missing:
        reasons.append('Required cleanup match fields not captured: ' + ', '.join(missing))
    if cid == 'bestpractice.POL-CLEANUP' and (evidence.get('cleanup_assessment') or {}).get('explicit_log_end') != 'yes':
        reasons.append('Explicit session-end logging evidence is unavailable.')
    plans = {
        'bestpractice.PRF-VULNERABILITY': 'Collect the referenced vulnerability profile rules, exceptions and effective content-default signature actions for the exact installed content version. Review these read-only before deciding whether any action needs changing.',
        'bestpractice.PRF-ANTIVIRUS': 'Collect the referenced antivirus profile definitions and decoder actions for the installed content version; distinguish absent definitions from defaults and actual inspection evidence.',
        'bestpractice.PRF-WILDFIRE': 'Collect the referenced WildFire profile definitions, ordered application/file-type/direction/cloud settings and separate submission/cloud observations. An attachment alone does not establish coverage or submissions.',
        'bestpractice.NET-VPN-CRYPTO': 'Collect the referenced IKE and IPsec profile definitions with encryption, hash/authentication and DH settings, plus negotiated-state evidence if required. Do not infer algorithms from a missing profile name.',
        'bestpractice.POL-CLEANUP': 'Collect the final enabled rule with all match conditions, rule type, schedule, negation and explicit session-end logging; review policy order read-only.',
        'policy.own_traffic': 'Collect scoped traffic/session evidence for the firewall service-route source, intended destinations, applications, rule identities and capture window before attributing cloud faults to policy.',
        'policy.new_denies': 'Collect dated catch-all deny observations with device/vsys/rule identity and a comparable baseline before assessing whether denied traffic is new.',
        'policy.rule_hits': 'Collect matched per-rule counters, counter resets, first/last-hit timestamps and representative traffic periods. Confirm owner purpose and standby/seasonal requirements before considering a rule change.',
        'content.activation': 'Collect current update jobs, installed content versions and current pending-activation evidence; historical pending events alone do not establish that a commit is needed.'}
    step = plans.get(cid)
    if step is None and cid == 'licences.value.globalprotect':
        step = 'Collect scoped GlobalProtect client/session and paid-capability use evidence if operation assessment is required. Keep the recorded entitlement, configuration and observed operation separate.'
    elif step is None and cid.startswith('licences.value.'):
        step = 'Collect the missing linked component, configuration or use evidence named in this finding. Keep entitlement, configuration and operation separate; obtain owner-supplied contract or tenant evidence only where required.'
    return dict(reasons=reasons or [row.get('summary') or 'Required evidence is missing, ambiguous or not assessed.'],
                steps=[step or 'Collect or verify the missing or ambiguous evidence identified by this finding before considering any configuration change.'],
                intent='read-only-evidence-collection')


def condition_guidance(row):
    """New snapshots only: help and commands follow the recorded state."""
    e, status = row['explain'], row['status']
    specific = e.get('specific') or {}
    if status == 'review':
        def conditional(text):
            if text.strip().lower().startswith(REVIEW_PREFIXES + ('if ', 'when ', 'before ', 'only ')):
                return text
            return 'If the review confirms this change is required: ' + text
        e['steps'] = [conditional(v) for v in e.get('steps', [])]
        if specific.get('steps'):
            specific['steps'] = [conditional(v) for v in specific['steps']]
        # Unresolved applicability does not select configuration/operator commands.
        items = [i for i in e.get('cli_items', []) if i.get('kind') in ('check', 'gui')]
        e['cli_items'], e['cli'] = items, [i['cmd'] for i in items]
    elif status == 'unknown':
        plan = collection_plan(row)
        row['evidence_collection'] = plan
        e['steps'] = list(plan['steps'])
        e.pop('specific', None)
        e['cli'], e['cli_items'], e['verify'], e['verify_items'] = [], [], [], []
        e['impact'], row['fix'] = '', ''
    elif status not in ('bad', 'warn'):
        text = ('No corrective change is indicated by this check; retain monitoring of its named predicate.' if status == 'ok' else
                'Collect or verify the missing or ambiguous evidence identified by this finding before considering a configuration change.' if status == 'unknown' else
                'Verify entitlement and deployment scope using the supplied records and contract evidence; local absence alone is not commercial absence.' if status == 'unlicensed' else
                'Review this observation against site requirements; no fault or corrective change is established by this informational result.')
        steps = specific.get('steps') or []
        e['steps'] = steps if status == 'info' and steps else ([] if status == 'ok' else [text])
        e.pop('specific', None)
        e['cli'], e['cli_items'] = [], []
        row['fix'] = ''


def next_action(row):
    """Freeze one status-aware next action with new reports; renderers never refresh it."""
    e = row.get('explain') or {}
    specific = (e.get('specific') or {}).get('steps') or []
    general = e.get('steps') or []
    candidates = specific + general + ([row['fix']] if row.get('fix') else [])
    status = row.get('status')
    if status == 'ok':
        return dict(intent='none', text='No corrective change is indicated by this check; retain monitoring of its named predicate.', basis='Captured check result only; no whole-feature guarantee.')
    if status in ('info', 'unknown', 'unlicensed'):
        return dict(intent={'info':'review-information', 'unknown':'collect-evidence', 'unlicensed':'verify-entitlement'}[status],
                    text=next(iter(general), 'Review the captured evidence and applicability before any change.'),
                    basis='This state does not establish a corrective configuration change.')
    review = status == 'review'
    if review:
        # A review action stays a review (PH-235); without one, name the finding so it is not one shared sentence everywhere (PH-360).
        subject = str(row.get('title') or '').split('] ', 1)[-1].strip().rstrip('.')
        text = next((v for v in candidates if v.strip().lower().startswith(REVIEW_PREFIXES)),
                    ('Review the captured evidence for "' + subject + '" against the current state and site requirements before deciding whether a change is needed.')
                    if subject else 'Review the captured evidence, current state and site requirements before deciding whether a change is needed.')
    else:
        text = next(iter(specific or general or candidates), 'Review the recorded evidence and applicability before any change.')
    return dict(intent='review' if review else 'verify-and-remediate', text=text,
                basis='Captured with this assessment; implementation guidance is conditional on applicability and approval.')


def freeze(report):
    from . import registry
    if report.get('snapshot', {}).get('schema_version') == SCHEMA_VERSION:
        return redact(report)
    for row in report.get('results', []):
        row.setdefault('explain', copy.deepcopy(registry.advice(base_id(row), row.get('advice'))))
        condition_guidance(row)
        row.setdefault('next_action', next_action(row))
    report.setdefault('status_labels', copy.deepcopy(registry.advice_data().get('status_labels', {})))
    report.setdefault('advice_version', registry.advice_data().get('version'))
    report['snapshot'] = dict(schema_version=SCHEMA_VERSION,
                             engine_version=report.get('meta', {}).get('package_version'),
                             advice_version=report['advice_version'],
                             knowledge_sha256={f: hashlib.sha256(pkgutil.get_data('pan_health', f)).hexdigest() for f in DATA_FILES})
    return redact(report)


def render_snapshot(report):
    """Legacy reports stay identifiable; rendering never silently refreshes advice."""
    out = copy.deepcopy(report)
    if not out.get('snapshot'):
        out['legacy_snapshot'] = True
    for row in out.get('results', []):
        row.setdefault('explain', {'what': 'Original guidance was not captured in this legacy report.',
                                   'why': 'Run a fresh assessment for current guidance.', 'steps': [], 'verify': []})
    return redact(out)


def current_guidance(report):
    """An explicitly requested, separate view; does not mutate the saved assessment."""
    from . import registry
    return redact({'view': 'current-guidance', 'original_report_id': report.get('id'),
            'advice_version': registry.advice_data().get('version'),
            'guidance': [{'check_id': r['check_id'], 'explain': registry.advice(base_id(r), r.get('advice'))}
                         for r in report.get('results', [])]})
