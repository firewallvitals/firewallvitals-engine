"""Bounded archive/XML ingestion shared by native and browser analysis."""
import contextlib
import gzip
import io
import tarfile
import time
import xml.etree.ElementTree as ET
from pathlib import PurePosixPath

MAX_INPUT = 512 * 1024 * 1024
MAX_UNPACKED = 2 * 1024 * 1024 * 1024
MAX_RETAINED = 256 * 1024 * 1024
MAX_XML = 64 * 1024 * 1024
MAX_SECONDS = 90
MAX_XML_NODES = 500000
MAX_XML_DEPTH = 128


class InputLimit(ValueError):
    """Processing stopped; no complete assessment may be claimed."""


class Budget:
    def __init__(self, *, unpacked=MAX_UNPACKED, retained=MAX_RETAINED, seconds=MAX_SECONDS):
        self.max_unpacked, self.max_retained = unpacked, retained
        self.deadline = time.monotonic() + seconds
        self.unpacked = self.retained = self.members = 0

    def check(self):
        if time.monotonic() > self.deadline:
            raise InputLimit('analysis time budget exceeded; processing is incomplete')

    def keep(self, data):
        self.check()
        self.retained += len(data)
        if self.retained > self.max_retained:
            raise InputLimit('total retained input budget exceeded; processing is incomplete')
        return data

    def describe(self):
        return dict(complete=True, unpacked_bytes=self.unpacked, retained_bytes=self.retained, archive_members=self.members)


class _Reader:
    def __init__(self, stream, budget):
        self.stream, self.budget = stream, budget

    def read(self, n=-1):
        self.budget.check()
        left = self.budget.max_unpacked - self.budget.unpacked
        data = self.stream.read(min(n if n >= 0 else left + 1, left + 1))
        self.budget.unpacked += len(data)
        if self.budget.unpacked > self.budget.max_unpacked:
            raise InputLimit('total decompressed input budget exceeded; processing is incomplete')
        return data


def check_size(path, maximum=MAX_INPUT):
    if path.stat().st_size > maximum:
        raise InputLimit('input exceeds the file-size limit')


@contextlib.contextmanager
def archive(path, budget=None):
    check_size(path)
    budget = budget or Budget()
    with open(path, 'rb') as raw:
        gz = raw.read(2) == b'\x1f\x8b'
        raw.seek(0)
        stream = gzip.GzipFile(fileobj=raw) if gz else raw
        try:
            with tarfile.open(fileobj=_Reader(stream, budget), mode='r|') as tf:
                yield tf, budget
        finally:
            if gz:
                stream.close()


def members(tf, budget, maximum):
    seen = set()
    for item in tf:
        budget.check()
        budget.members += 1
        if budget.members > maximum:
            raise InputLimit('archive member-count limit exceeded; processing is incomplete')
        name = item.name
        parts = PurePosixPath(name).parts
        if len(name) > 1024 or name.startswith('/') or '..' in parts or '\\' in name or '\x00' in name:
            raise InputLimit('unsafe archive member name')
        if item.isfile():
            normal = str(PurePosixPath(name))
            if normal in seen:
                raise InputLimit('duplicate archive member; input is ambiguous')
            seen.add(normal)
        yield item


def read_member(tf, item, budget, maximum):
    if not item.isfile() or item.size > maximum:
        raise InputLimit('required archive member exceeds its limit or is not a regular file')
    f = tf.extractfile(item)
    if f is None:
        raise InputLimit('required archive member could not be read')
    data = f.read(item.size + 1)
    if len(data) != item.size:
        raise InputLimit('truncated archive member')
    return budget.keep(data)


def xml(data, maximum=MAX_XML):
    if isinstance(data, str):
        data = data.encode()
    if len(data) > maximum:
        raise InputLimit('XML input exceeds its size budget')
    # PAN-OS configuration/operational XML needs no DTD or entity definitions.
    # Reject UTF-16/32 as well, so declaration scanning cannot be bypassed by NULs.
    if b'\x00' in data or b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():
        raise InputLimit('DTD, entities and UTF-16/32 XML are not accepted')
    parser = ET.XMLPullParser(events=('start', 'end'))
    root, depth, nodes = None, 0, 0
    for start in range(0, len(data), 65536):
        parser.feed(data[start:start + 65536])
        for event, el in parser.read_events():
            if event == 'start':
                root = el if root is None else root
                depth += 1
                nodes += 1
                if depth > MAX_XML_DEPTH or nodes > MAX_XML_NODES:
                    raise InputLimit('XML depth or element-count budget exceeded')
            else:
                depth -= 1
    parser.close()
    if root is None:
        raise ValueError('empty XML input')
    return root


def xml_file(path):
    check_size(path, MAX_XML)
    return xml(path.read_bytes())
