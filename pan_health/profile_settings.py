"""Unscored, explicit security-profile settings attached to enabled allow rules.

This inventory makes no default, efficacy or best-practice score inference.
Only the named fields below can leave the captured XML through this module.
"""
from .bestpractice import Audit, m
from .engine import result

KINDS = ('spyware', 'vulnerability', 'url-filtering', 'virus', 'file-blocking', 'wildfire-analysis')


def value(e, path):
    node = e.find(path)
    if node is None:
        return None
    if len(node):
        return [c.tag for c in node]
    return node.text.strip() if node.text and node.text.strip() else None


def members(e, path):
    node=e.find(path)
    return m(e,path) if node is not None else None


def inventory(ctx):
    cfg=ctx.config()
    audit=Audit(cfg, captured_profiles=ctx.try_get('predefined_security_profiles'))
    items, locators, refs, overview = [], [], [], []
    sources=['config']
    # A no-rule template is not evidence of use; do not inventory unused definitions.
    for kind in KINDS:
        names=sorted({n for rule in audit.allow for n in audit.rule_profiles(rule,kind)})
        for name in names:
            rules=[r for r in audit.allow if name in audit.rule_profiles(r,kind)]
            profile=audit.profiles.get(kind,{}).get(name)
            basis='configuration'
            if profile is None:
                profile=audit.captured_profiles.get(kind,{}).get(name)
                basis='captured predefined profiles' if profile is not None else 'unresolved reference'
                if profile is not None and 'predefined_security_profiles' not in sources:sources.append('predefined_security_profiles')
            local=any(e.get('name')==name for e in audit.vs.findall('profiles/'+kind+'/entry'))
            base=('unresolved profiles/' if profile is None else 'captured predefined/profiles/' if basis=='captured predefined profiles' else 'devices/entry/vsys/entry/profiles/' if local else 'shared/profiles/')+kind+'/entry[@name='+repr(name)+']'
            metadata=dict(profile_type=kind,profile=name,rules=[r.get('name') for r in rules],basis=basis,
                          resolution='resolved' if profile is not None else 'contents unavailable',effective_inspection='unverified')
            def record(suffix,label,settings):
                path=base+suffix if profile is not None else None
                if path:locators.append(path)
                items.append(dict(object=kind+' / '+name+' / '+label,settings=settings,locator=path))
            record('', 'attachment',metadata)
            overview.append(dict(profile_type=kind,profile=name,allow_rules=len(rules),basis=basis,resolution=metadata['resolution']))
            for r in rules:
                path='devices/entry/vsys/entry/rulebase/security/rules/entry[@name='+repr(r.get('name'))+']/profile-setting'
                refs.append(dict(rule=r.get('name'),profile_type=kind,profile=name,groups=m(r,'profile-setting/group'),locator=path))
                locators.append(path)
            if profile is None:continue
            if kind in ('spyware','vulnerability'):
                record('', 'inline analysis',dict(cloud_inline_analysis=value(profile,'cloud-inline-analysis')))
                for i,e in enumerate(profile.findall('rules/entry'),1):
                    fields=dict(order=i,rule=e.get('name'),threat_name=value(e,'threat-name'),category=value(e,'category'),
                                severity=members(e,'severity'),action=value(e,'action'),packet_capture=value(e,'packet-capture'))
                    if kind=='vulnerability':fields.update(host=value(e,'host'),cve=members(e,'cve'),vendor_id=members(e,'vendor-id'))
                    record('/rules/entry['+str(i)+']','signature rule '+str(i)+' '+str(e.get('name')),fields)
                for i,e in enumerate(profile.findall('threat-exception/entry'),1):
                    record('/threat-exception/entry['+str(i)+']','signature exception '+str(e.get('name')),dict(threat=e.get('name'),action=value(e,'action'),packet_capture=value(e,'packet-capture'),exempt_ips=[x.get('name') for x in e.findall('exempt-ip/entry')]))
                model='mica-engine-'+kind+'-enabled'
                for i,e in enumerate(profile.findall(model+'/entry'),1):
                    record('/'+model+'/entry['+str(i)+']','inline detector '+str(e.get('name')),dict(detector=e.get('name'),inline_policy_action=value(e,'inline-policy-action'),local_deep_learning=value(e,'local-deep-learning')))
            if kind=='spyware':
                for collection in ('dns-security-categories','lists'):
                    for i,e in enumerate(profile.findall('botnet-domains/'+collection+'/entry'),1):
                        record('/botnet-domains/'+collection+'/entry['+str(i)+']','DNS '+collection+' '+str(e.get('name')),dict(category=e.get('name'),action=value(e,'action'),log_severity=value(e,'log-level'),packet_capture=value(e,'packet-capture'),assessment='captured value only; no additional category verdict'))
                record('/botnet-domains/sinkhole','DNS sinkhole addresses',{k.replace('-','_'):value(profile,'botnet-domains/sinkhole/'+k) for k in ('ipv4-address','ipv6-address')})
                record('/botnet-domains','DNS additional settings',dict(query_type_action=value(profile,'botnet-domains/rtype-action'),whitelist=[e.get('name') for e in profile.findall('botnet-domains/whitelist/entry')]))
            elif kind=='url-filtering':
                record('/credential-enforcement','credential detection',dict(mode=value(profile,'credential-enforcement/mode'),log_severity=value(profile,'credential-enforcement/log-severity'),enforcement='unverified'))
                for action in ('allow','alert','block','continue','override'):
                    for area in ('','credential-enforcement/'):
                        if profile.find(area+action) is not None:
                            record('/'+area+action,('credential submission ' if area else 'site access ')+action,dict(action=action,categories=m(profile,area+action)))
                record('', 'additional URL settings',{k.replace('-','_'):value(profile,k) for k in ('log-container-page-only','safe-search-enforcement','cloud-inline-cat','local-inline-cat','http-header-logging','log-http-hdr-xff','log-http-hdr-user-agent','log-http-hdr-referer')})
            elif kind=='virus':
                for i,e in enumerate(profile.findall('decoder/entry'),1):
                    record('/decoder/entry['+str(i)+']','decoder '+str(e.get('name')),dict(decoder=e.get('name'),action=value(e,'action'),wildfire_action=value(e,'wildfire-action'),mlav_action=value(e,'mlav-action')))
                for i,e in enumerate(profile.findall('mlav-engine-filebased-enabled/entry'),1):
                    record('/mlav-engine-filebased-enabled/entry['+str(i)+']','file model '+str(e.get('name')),dict(model=e.get('name'),policy_action=value(e,'mlav-policy-action')))
                record('', 'additional antivirus settings',{k.replace('-','_'):value(profile,k) for k in ('packet-capture','hold-mode','hold-time','wildfire-inline-ml')})
                for i,e in enumerate(profile.findall('exception/entry'),1):
                    record('/exception/entry['+str(i)+']','antivirus exception '+str(e.get('name')),dict(signature=e.get('name'),action=value(e,'action')))
            elif kind in ('file-blocking','wildfire-analysis'):
                for i,e in enumerate(profile.findall('rules/entry'),1):
                    record('/rules/entry['+str(i)+']','file rule '+str(i)+' '+str(e.get('name')),dict(order=i,rule=e.get('name'),applications=members(e,'application'),file_types=members(e,'file-type'),direction=value(e,'direction'),action=value(e,'action') if kind=='file-blocking' else None,analysis=value(e,'analysis') if kind=='wildfire-analysis' else None))
    for r in audit.allow:
        for group in m(r,'profile-setting/group'):
            if group not in audit.groups:
                path='devices/entry/vsys/entry/rulebase/security/rules/entry[@name='+repr(r.get('name'))+']/profile-setting/group'
                items.append(dict(object='Rule '+str(r.get('name'))+' / unresolved group',settings=dict(group=group,resolution='definition absent from this input'),locator=path));locators.append(path)
    limits=['Explicit fields of profiles referenced by enabled allow rules only; disabled rules and unused definitions are excluded.',
            'Missing values are not recorded, not inferred defaults or disabled features. Ordered rule criteria and exceptions require complete effective-policy review.',
            'Referenced profile attachments and explicit configuration settings, grouped by profile and rule.']
    return result('profiles.settings','policy','Captured security-profile settings (unscored)','info',
                  f'{len(overview)} referenced profiles across {len(audit.allow)} enabled allow rules; {len(items)} captured setting rows.',
                  dict(observed=dict(items=items,locators=sorted(set(locators)),source_keys=sources,details_recorded=bool(items),limits=limits),
                       references=refs,profiles=overview,scored=False,effective_inspection='unverified',
                       view_tables=[dict(title='Referenced security profiles',columns=[dict(key=k,label=label) for k,label in [('profile_type','Profile type'),('profile','Profile'),('allow_rules','Allow rules'),('basis','Source'),('resolution','Resolution')]],rows=overview,note='Captured attachments and settings only; no additional score.')] ))
