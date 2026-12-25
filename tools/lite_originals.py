"""Restore reviewed Chromium text files after the complete ungoogled layers.

Only pinned preimages may be replaced. Resources keep the separate binary gate.
The original files come from the same verified archive, before upstream edits.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

try:
    from .google_services_inputs import owned, write_if_changed
except ImportError:
    from google_services_inputs import owned, write_if_changed


# Paths, post-ungoogled preimages and original Chromium bytes (or absence).
# Refresh only after reviewing the three-way comparison for a new release.
ORIGINALS_SHA256 = 'ae20f8f4d0904b70582e166170863e55f6447312efd2ca59b79c75ef68927869'


def originals(port):
    pairs = {r['path']: (r['before'], r['after'])
             for r in port['sourceFiles'] if r.get('original') is True}
    mapping = sorted((name, *ids) for name, ids in pairs.items())
    if hashlib.sha256(json.dumps(mapping, separators=(',', ':')).encode()).hexdigest() != ORIGINALS_SHA256:
        raise ValueError('Changed Chromium original-file selection or identity')
    return pairs


def read_checked(root: Path, name: str, expected: str | None):
    path = owned(root, name)
    if path.exists() and not path.is_file():
        raise ValueError('Expected a regular source file: ' + name)
    data = path.read_bytes().replace(b'\r\n', b'\n') if path.is_file() else None
    if (hashlib.sha256(data).hexdigest() if data is not None else None) != expected:
        raise ValueError('Original-file identity mismatch: ' + name)
    return data


def cache(src, directory, pairs):
    for name, (_, original) in pairs.items():
        data = read_checked(src, name, original)
        if data is not None:
            write_if_changed(owned(directory, name), data)
        else:
            read_checked(directory, name, None)


def restore(src, directory, pairs, *, reverse=False):
    # Check both sides of every operation before changing any source.
    plan = []
    for name, (before, after) in pairs.items():
        if reverse:
            before, after = after, before
        old = read_checked(src, name, before)
        new = read_checked(directory, name, after)
        plan.append((owned(src, name), old, new))

    def install(path, data):
        if data is None:
            path.unlink()
        else:
            write_if_changed(path, data)

    applied = []
    try:
        for path, old, new in plan:
            install(path, new)
            applied.append((path, old))
    except BaseException:
        for path, old in reversed(applied):
            install(path, old)
        raise
