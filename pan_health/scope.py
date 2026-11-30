"""Explicit device/vsys selection. Panorama policy composition is not guessed."""
import copy


class UnsupportedScope(ValueError):
    pass


def _duplicate(root, parent, names):
    """Where the duplicate is, as the XPath an administrator can look up (PH-416: IronSkillet 10.0 has two log-forwarding profiles 'default')."""
    clip = lambda s: s if len(s) <= 64 else s[:63] + '…'
    name = next(n for n in names if names.count(n) > 1)
    up = {c: p for p in root.iter() for c in p}
    steps, node = [], parent
    while node is not None:
        steps.append(node.tag + (f"[@name='{clip(node.get('name'))}']" if node.tag == 'entry' and node.get('name') is not None else ''))
        node = up.get(node)
    where = 'unnamed entries' if name is None else f"entries named '{clip(name)}'"
    return f"{names.count(name)} {where} in /{'/'.join(reversed(steps))}"


def scopes(root):
    if root is None or root.tag != 'config':
        raise UnsupportedScope('a PAN-OS <config> root is required')
    for path in ('.//device-group/entry', './/template/entry', './/template-stack/entry',
                 './/pre-rulebase', './/post-rulebase', './/shared-gateway/entry'):
        if root.find(path) is not None:
            raise UnsupportedScope('Panorama policy hierarchy or shared gateways need an effective firewall configuration; this layout is not assessed')
    out, device_names = [], set()
    if len(root.findall('devices/entry')) > 1:
        raise UnsupportedScope('multi-device input needs one effective firewall configuration per device; operational evidence cannot be attributed')
    for parent in root.iter():
        names = [e.get('name') for e in parent.findall('entry')]
        if len(names) != len(set(names)):
            raise UnsupportedScope('duplicate named entries make this configuration ambiguous: ' + _duplicate(root, parent, names))
    for device in root.findall('devices/entry'):
        dn = device.get('name') or ''
        if dn in device_names:
            raise UnsupportedScope('duplicate device entries are ambiguous')
        device_names.add(dn)
        for vsys in device.findall('vsys/entry'):
            vn = vsys.get('name') or ''
            if not dn or not vn or max(len(dn), len(vn)) > 128:
                raise UnsupportedScope('device and virtual-system names are required')
            out.append((dn, vn))
    if len(out) > 64:
        raise UnsupportedScope('this assessment supports at most 64 explicit device/vsys scopes')
    if not out or len(out) != len(set(out)):
        raise UnsupportedScope('unique device/vsys entries are required; templates are not firewall assessments')
    return out


def select(root, device_name, vsys_name):
    """Keep shared objects and exactly one device/vsys. Local objects override shared."""
    if (device_name, vsys_name) not in scopes(root):
        raise UnsupportedScope('the requested device/vsys is absent')
    out = copy.deepcopy(root)
    shared = out.find('shared')
    if shared is not None:
        out.remove(shared)
        out.insert(0, shared)  # all legacy iteration helpers also see local overrides last
    devices = out.find('devices')
    for device in list(devices):
        if device.get('name') != device_name:
            devices.remove(device)
            continue
        systems = device.find('vsys')
        for vsys in list(systems):
            if vsys.get('name') != vsys_name:
                systems.remove(vsys)
    return out


def require_single(root):
    found = scopes(root)
    if len(found) != 1:
        raise UnsupportedScope('select a device/vsys before resolving objects or running Audit; pan_health.run assesses all scopes')
    return found[0]
