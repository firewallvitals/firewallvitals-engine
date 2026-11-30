"""Read-only PAN-OS XML API client. guard() refuses anything that could change the firewall BEFORE a request is sent:
only <show> operational commands, the read-only licence listing, a configuration export and log queries are allowed."""
import json
import re
import ssl
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

FORBIDDEN = re.compile(r'<\s*(set|edit|delete|move|rename|clone|commit|request|clear|debug|test|load|save|revert|override|'
                       r'restart|shutdown|reboot|upgrade|install|download)\b', re.I)
LICENSE_INFO = '<request><license><info></info></license></request>'    # the one 'request': it only lists the installed licences
LOG_TYPES = {'traffic', 'threat', 'url', 'system', 'config', 'globalprotect', 'auth', 'userid', 'decryption', 'wildfire', 'hipmatch'}
PARAMS = {'type', 'cmd', 'category', 'log-type', 'query', 'nlogs', 'skip', 'dir', 'action', 'job-id'}


class ReadOnlyRefused(PermissionError):
    """A request that could change the firewall was refused before anything was sent."""


def guard(params):
    for k in params:
        if k not in PARAMS:
            raise ReadOnlyRefused(f'refused parameter {k!r}')
    t = params.get('type')
    if t == 'op':
        cmd = (params.get('cmd') or '').strip()
        if cmd == LICENSE_INFO:
            return
        if not cmd.lower().startswith('<show>') or FORBIDDEN.search(cmd):
            raise ReadOnlyRefused(f'refused non-read-only op command: {cmd[:80]}')
    elif t == 'export':
        if params.get('category') != 'configuration':
            raise ReadOnlyRefused('refused export category')
    elif t == 'log':
        if 'action' in params:
            if params['action'] != 'get' or not str(params.get('job-id', '')).isdigit():
                raise ReadOnlyRefused('refused log action')
        elif params.get('log-type') not in LOG_TYPES:
            raise ReadOnlyRefused('refused log type')
    else:
        raise ReadOnlyRefused(f'refused API type {t!r}')


class Client:
    """host + key_file for standalone use, or transport(params, label) -> bytes when a host platform sends the requests itself."""

    def __init__(self, host=None, key_file=None, verify=True, ca_file=None, timeout=60, audit_file=None, transport=None):
        self.host, self.key_file, self.timeout, self.transport = host, key_file, timeout, transport
        self.audit_file = Path(audit_file) if audit_file else None
        self.calls = []
        self.ctx = None
        if transport is None:
            if not host or not key_file:
                raise ValueError('host and key_file are needed when no transport is given')
            self.ctx = (ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()) if verify \
                else ssl._create_unverified_context()   # firewall management often uses its own self-signed certificate

    def _note(self, params, label, status, size, t0, err):
        from .redaction import redact_text
        label, err = redact_text(label), redact_text(err)
        rec = dict(at=time.strftime('%Y-%m-%d %H:%M:%S'), type=params.get('type'), what=label[:200], status=status, bytes=size,
                   ms=int((time.time() - t0) * 1000), error=err[:300])
        self.calls.append(rec)
        if self.audit_file:
            with self.audit_file.open('a') as f:
                f.write(json.dumps(rec) + '\n')

    def send(self, params, label):
        guard(params)
        t0 = time.time()
        if self.transport is not None:
            try:
                data = self.transport(params, label)
            except Exception as e:   # noqa: BLE001 - record, then re-raise
                self._note(params, label, 'failed', 0, t0, str(e))
                from .redaction import redact_text
                raise RuntimeError(redact_text(str(e))) from None
            self._note(params, label, 'ok', len(data), t0, '')
            return data
        key = Path(self.key_file).expanduser().read_text().strip()
        body = urllib.parse.urlencode({**params, 'key': key}).encode()
        del key
        status, err, data = 'ok', '', b''
        try:
            req = urllib.request.Request(f'https://{self.host}/api/', data=body, method='POST')
            with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
                data = r.read()
            if b'status="error"' in data[:300]:
                from .redaction import redact_text
                status, err = 'api-error', re.sub(r'<[^>]+>', ' ', redact_text(data.decode(errors='replace'))).strip()[:400]
        except Exception as e:   # noqa: BLE001
            status, err = 'failed', str(e)
        self._note(params, label, status, len(data), t0, err)
        if status != 'ok':
            from .redaction import redact_text
            raise RuntimeError(f'{redact_text(label)}: {status} {redact_text(err)[:200]}')
        return data

    def op(self, cmd, label=None):
        from .redaction import redact_text
        root = ET.fromstring(self.send({'type': 'op', 'cmd': cmd}, label or redact_text(cmd)[:120]))
        res = root.find('result')
        return res if res is not None else root

    def tls_certificate(self):
        """The certificate the management web interface presents (1.9.0) - read from the TLS handshake of a live connection."""
        if not self.host:
            raise LookupError('mgmt_tls_cert')
        return tls_certificate(self.host)

    def export_config(self):
        return ET.fromstring(self.send({'type': 'export', 'category': 'configuration'}, 'export running-config'))

    def logs(self, log_type, query, nlogs=5000, wait_s=180):
        """Run one log query (asynchronous job on the firewall) and return its entries as dicts."""
        root = ET.fromstring(self.send({'type': 'log', 'log-type': log_type, 'query': query, 'nlogs': str(nlogs)}, f'log query {log_type}'))
        job = (root.findtext('.//job') or '').strip()
        if not job.isdigit():
            raise RuntimeError('log query returned no job id')
        deadline = time.time() + wait_s
        while True:
            r = ET.fromstring(self.send({'type': 'log', 'action': 'get', 'job-id': job}, f'log result {log_type}'))
            if (r.findtext('.//job/status') or '').strip() == 'FIN':
                return [{c.tag: (c.text or '').strip() for c in e} for e in r.iterfind('.//logs/entry')]
            if time.time() > deadline:
                raise RuntimeError('log query timed out')
            time.sleep(2)


def tls_certificate(host, port=443, timeout=10):
    """The certificate a firewall's management web interface presents: TLS handshake only, no request is sent (live module / CLI only - a
    tech support file does not hold the factory web certificate). -> {not_after, subject, issuer, self_signed, basis}."""
    import os
    import socket
    import tempfile
    h, _, p = str(host).partition(':')
    ctx = ssl._create_unverified_context()   # the factory certificate is self-signed; only its dates are read
    with socket.create_connection((h, int(p or port)), timeout=timeout) as raw, ctx.wrap_socket(raw, server_hostname=h) as t:
        der = t.getpeercert(binary_form=True)
    fd, path = tempfile.mkstemp(suffix='.pem')
    try:
        os.write(fd, ssl.DER_cert_to_PEM_cert(der).encode())
        os.close(fd)
        d = ssl._ssl._test_decode_cert(path)
    finally:
        os.unlink(path)
    name = lambda k: ', '.join('='.join(x) for rdn in d.get(k, ()) for x in rdn)
    return {'not_after': d.get('notAfter', ''), 'subject': name('subject'), 'issuer': name('issuer'), 'self_signed': name('subject') == name('issuer'),
            'basis': 'TLS handshake with the management interface'}
