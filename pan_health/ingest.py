"""Credential protection at bounded input readers, before health assessment.

Only selected, decoded analysis inputs are covered. Original files, ignored
archive members and unknown binary/unlabelled secrets are not rewritten.
"""
import copy
import hashlib
import hmac
import re
import secrets

from . import safety
from .redaction import MASK, redact_text, secret_name


class MaskingError(ValueError):
    """No unsanitized fallback is permitted."""


def local_name(name):
    return str(name).rsplit('}', 1)[-1].split(':')[-1]


class InputMasker:
    def __init__(self, key=None):
        # Optional key is a private deterministic test seam, never input metadata.
        self._key = key if key is not None else secrets.token_bytes(32)
        self._issued = set()
        self.fields = self.texts = self.xml_inputs = self.replacements = 0

    def mask(self, value, field=''):
        if not value or not value.strip():
            return value
        if value in self._issued or value in (MASK, '[PRIVATE KEY REDACTED]', '[removed:md5]', '[removed:$1$]'):
            return value
        if field == 'userinfo':
            # Keep URL syntax and missing/empty password facts. URI-safe aliases
            # must not introduce brackets, delimiters or an apparent IPv6 host.
            user, sep, password = value.partition(':')
            return self.mask(user, 'url-user') + sep + (self.mask(password, 'url-password') if sep else '')
        self.replacements += 1
        if self.replacements > 200000:
            raise MaskingError('Credential masking limit reached; analysis stopped.')
        probe = value.strip()
        if len(probe) > 1 and probe[0] in ('"', "'") and probe[-1] == probe[0]:
            probe = probe[1:-1]
        if local_name(field).lower().replace('-', '').replace('_', '') == 'phash' and probe.startswith('$1$'):
            return '[removed:md5]'
        if field == 'privatekeypem':
            return '[PRIVATE KEY REDACTED]'
        # Keyed aliases preserve equality/distinction across definitions and
        # references (including both files in a pair), without a raw-value map.
        tag = 'PH_REDACTED_' + hmac.new(self._key, value.encode('utf-8', 'replace'), hashlib.sha256).hexdigest()
        self._issued.add(tag)
        return tag

    def text(self, value):
        if not isinstance(value, str):
            return value
        self.texts += 1
        try:
            return redact_text(value, _replace=self.mask)
        except MaskingError:
            raise
        except Exception:
            raise MaskingError('Credential masking failed; analysis stopped.') from None

    def tree(self, root, copy_root=True):
        """Copy and sanitize a bounded parsed XML tree; keep all schema structure."""
        self.xml_inputs += 1
        root = copy.deepcopy(root) if copy_root else root
        metadata = frozenset(('lifetime', 'key-lifetime', 'key-size', 'algorithm', 'encoding', 'format', 'type'))
        def walk(node, ancestors, protected=False, hint=''):
            tag = local_name(node.tag).lower()
            path = ancestors + (tag,)
            designated = tag in ('field', 'property', 'param', 'parameter', 'setting') and secret_name(node.get('name', ''))
            contextual = tag in ('key', 'value', 'encrypted', 'data', 'member') and 'certificate' in ancestors
            explicit = secret_name(tag) or designated or contextual
            secret_context = explicit or (protected and tag not in metadata)
            field = node.get('name') if designated else tag if explicit else hint
            for name, value in list(node.attrib.items()):
                attr = local_name(name)
                if secret_name(attr) or ((secret_context or designated) and attr in ('key', 'value', 'encrypted', 'data')):
                    self.fields += 1
                    node.set(name, self.mask(value, local_name(name)))
                else:
                    node.set(name, self.text(value))
            if secret_context:
                self.fields += 1
                if node.text is not None:
                    node.text = self.mask(node.text, field)
            elif node.text:
                node.text = self.text(node.text)
            if node.tail:
                # Tail text belongs to the parent, not to the current element.
                node.tail = self.mask(node.tail, hint) if protected else self.text(node.tail)
            for child in node:
                walk(child, path, secret_context, field)
        try:
            walk(root, ())
        except (MaskingError, safety.InputLimit):
            raise
        except Exception:
            raise MaskingError('Credential masking failed; analysis stopped.') from None
        return root

    def xml_bytes(self, data):
        import xml.etree.ElementTree as ET
        return ET.tostring(self.tree(safety.xml(data), copy_root=False), encoding='utf-8')

    def bytes(self, data, xml=False):
        if xml:
            out = self.xml_bytes(data)
        else:
            if data.startswith((b'\xff\xfe', b'\xfe\xff')):
                value = data.decode('utf-16', 'replace')
            elif b'\x00' in data:
                raise MaskingError('Unsupported binary analysis input; credential masking cannot be completed.')
            else:
                value = data.decode('utf-8', 'replace')
            out = self.text(value).encode('utf-8')
        if len(out) > safety.MAX_RETAINED:
            raise MaskingError('Credential masking output limit reached; analysis stopped.')
        return out

    def describe(self):
        return dict(stage='before-health-checks', status='applied', policy='PH-271-v1',
                    scope='Recognized credential fields and patterns in selected decoded analysis inputs',
                    fields_visited=self.fields, replacements=self.replacements,
                    xml_inputs=self.xml_inputs,
                    limits='Not anonymisation or whole-archive sanitisation. Unknown binary formats and unlabelled secrets are not fully covered; original source files remain unchanged.')
