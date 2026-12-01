"""Read-only projection of the Cybernova diagnostics journal for the Overview.

The journal is written by ``research-platform/console/diagnostics.py``: one
JSONL file per service plus three rotations (``console.jsonl.1`` .. ``.3``).
This module only reads it, only locally, and copies an allowlisted set of
scalar fields. Prompts, tool arguments, tool results, cookies and credentials
are never read out. Nothing here writes or rotates files.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import json
import os
import re

JOURNAL_NAME = 'console.jsonl'
ROTATIONS = ('.3', '.2', '.1', '')  # oldest first
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_LINES = 20000
MAX_EVENTS = 12
MAX_ERRORS = 8
MAX_NAMES = 60
MAX_LABEL = 80

SAFE_LABEL = re.compile(r'[A-Za-z0-9_.:\-]{1,160}')
SAFE_TIME = re.compile(r'[0-9T:.\-+Z]{1,40}')
SECRET = re.compile(
    r'(?i)(authorization|password|api[_-]?key|secret|token|cookie|session[_-]?id)'
    r'\s*[:=]\s*[^\s,;]+')
CONTROL = re.compile(r'[\x00-\x1f\x7f]')

# Only these scalar journal fields are copied; every other key is dropped.
STR_FIELDS = ('kind', 'mode', 'module', 'stage', 'status', 'tool', 'tool_group',
              'provider', 'model', 'error_type', 'error_code', 'method',
              'component', 'decision', 'action', 'finish_reason', 'shell', 'source')
INT_FIELDS = ('duration_ms', 'http_status', 'exit_code', 'round', 'tool_calls',
              'discovered_count', 'advertised_count', 'omitted_count',
              'local_count', 'remote_count', 'combined_count')
BOOL_FIELDS = ('timed_out', 'is_error', 'result_ok', 'verified')
TIME_FIELDS = ('ts', 'time', 'timestamp')

ERROR_STATUS = frozenset({'failed', 'error', 'blocked', 'timeout', 'denied', 'expired'})
CATALOG_READY = 'tool_catalog_ready'
CATALOG_ERROR_EVENTS = ('tool_catalog_error', 'tool_selection_error',
                        'agent_tool_selection_error')
OMITTED_NOTE = ('journal stores only omitted_count; per-tool names are not '
                'persisted by console/diagnostics.py')


def default_journal_dir() -> Path:
    """Mirror console.diagnostics.journal_dir() so the panel finds the journal."""
    configured = os.environ.get('CYBERNOVA_DIAGNOSTICS_DIR')
    if configured:
        return Path(configured).expanduser()
    db = os.environ.get('CYBERNOVA_COMM_DB')
    if db:
        return Path(db).expanduser().parent / 'diagnostics'
    if os.environ.get('LOCALAPPDATA'):
        return Path(os.environ['LOCALAPPDATA']) / 'CyberNova' / 'data' / 'diagnostics'
    return Path.home() / '.cybernova' / 'diagnostics'


def _safe(value, size=MAX_LABEL):
    if not isinstance(value, str):
        return None
    return CONTROL.sub(' ', SECRET.sub(r'\1[redacted]', value))[:size]


def _label(value):
    if isinstance(value, str) and SAFE_LABEL.fullmatch(value):
        return value[:MAX_LABEL]
    return None


def _count(value):
    if type(value) is int and 0 <= value <= 10 ** 9:
        return value
    return None


def _time(record):
    for field in TIME_FIELDS:
        value = record.get(field)
        if isinstance(value, str) and SAFE_TIME.fullmatch(value):
            return value
    return None


def _is_error(record, name):
    if record.get('is_error') is True:
        return True
    if isinstance(record.get('error_type'), str) or isinstance(record.get('error_code'), str):
        return True
    if isinstance(record.get('status'), str) and record['status'] in ERROR_STATUS:
        return True
    return bool(name) and name.endswith('_error')


def _project(record):
    """Allowlisted scalar projection of one journal record."""
    name = _label(record.get('event'))
    item = {'event': name, 'time': _time(record)}
    for field in STR_FIELDS:
        value = _label(record.get(field))
        if value is not None:
            item[field] = value
    for field in INT_FIELDS:
        value = _count(record.get(field))
        if value is not None:
            item[field] = value
    for field in BOOL_FIELDS:
        if record.get(field) is True:
            item[field] = True
    if _is_error(record, name):
        item['error'] = True
        detail = _safe(record.get('message') or record.get('error') or record.get('reason'), 160)
        if detail:
            item['detail'] = detail
    return item


def _catalog(record):
    """Counters only; never tool names that were not recorded."""
    groups = record.get('groups')
    labels = []
    if isinstance(groups, str):
        labels = [g for g in groups.split('.') if SAFE_LABEL.fullmatch(g)][:20]
    return {
        'time': _time(record),
        'discovered': _count(record.get('discovered_count')),
        'advertised': _count(record.get('advertised_count')),
        'omitted': _count(record.get('omitted_count')),
        'status': _label(record.get('status')),
        'decision': _label(record.get('decision')),
        'groups': labels,
    }


def _iter_records(paths, stats):
    """Yield parsed records oldest -> newest across the rotation chain."""
    budget = MAX_LINES
    for suffix in ROTATIONS:
        path = paths / (JOURNAL_NAME + suffix)
        try:
            if path.is_symlink() or not path.is_file():
                continue
            size = path.stat().st_size
            if size <= 0:
                stats['files'].append({'name': path.name, 'bytes': 0, 'lines': 0, 'skipped': 0})
                continue
            head_skipped = False
            with path.open('rb') as handle:
                if size > MAX_FILE_BYTES:
                    handle.seek(size - MAX_FILE_BYTES)
                    head_skipped = True
                    stats['truncated'] = True
                data = handle.read(MAX_FILE_BYTES)
        except OSError:
            continue
        lines = data.decode('utf-8', 'replace').splitlines()
        if head_skipped and lines:
            lines = lines[1:]  # first line may be partial
        file_lines = file_skipped = 0
        for line in lines:
            if budget <= 0:
                stats['truncated'] = True
                break
            budget -= 1
            file_lines += 1
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                file_skipped += 1
                continue
            if type(record) is not dict:
                file_skipped += 1
                continue
            yield record
        stats['skipped'] += file_skipped
        stats['lines'] += file_lines
        stats['files'].append({'name': path.name, 'bytes': size, 'lines': file_lines,
                               'skipped': file_skipped})


def _empty(journal, reason=None):
    return {
        'available': False,
        'reason': reason,
        'journal_dir': str(journal),
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'files': [], 'lines': 0, 'skipped': 0, 'truncated': False,
        'first_time': None, 'last_time': None,
        'tool_catalog': None, 'catalog_consistency': None, 'catalog_errors': {},
        'errors': {'total': 0, 'by_event': {}, 'by_component': {}, 'recent': []},
        'events': {'total': 0, 'by_name': {}, 'other': 0, 'recent': []},
        'omitted_names': None, 'omitted_names_available': False,
        'omitted_note': OMITTED_NOTE,
    }


def read_harness(base=None, max_events=MAX_EVENTS, max_errors=MAX_ERRORS):
    """Bounded read-only journal summary for the Overview snapshot."""
    journal = Path(base).expanduser() if base is not None else default_journal_dir()
    try:
        if journal.is_symlink() or not journal.is_dir():
            return _empty(journal, 'journal_absent')
    except OSError:
        return _empty(journal, 'journal_unreadable')

    stats = {'files': [], 'lines': 0, 'skipped': 0, 'truncated': False}
    by_name, by_event, by_component = {}, {}, {}
    recent, recent_errors = [], []
    catalog, catalog_errors, other = None, {}, 0
    total = 0
    first_time = last_time = None

    try:
        for record in _iter_records(journal, stats):
            total += 1
            item = _project(record)
            name = item.get('event') or 'unknown'
            if len(by_name) < MAX_NAMES or name in by_name:
                by_name[name] = by_name.get(name, 0) + 1
            else:
                other += 1
            if first_time is None:
                first_time = item.get('time')
            if item.get('time'):
                last_time = item['time']
            if name == CATALOG_READY:
                catalog = _catalog(record)
            if name in CATALOG_ERROR_EVENTS:
                catalog_errors[name] = catalog_errors.get(name, 0) + 1
            if item.get('error'):
                by_event[name] = by_event.get(name, 0) + 1
                bucket = (item.get('component') or item.get('module')
                          or item.get('stage') or 'unspecified')
                by_component[bucket] = by_component.get(bucket, 0) + 1
                recent_errors.append(item)
            recent.append(item)
    except OSError:
        return _empty(journal, 'journal_unreadable')

    result = _empty(journal, None if total else 'journal_empty')
    result['available'] = total > 0
    result.update({'files': stats['files'], 'lines': stats['lines'],
                   'skipped': stats['skipped'], 'truncated': stats['truncated'],
                   'first_time': first_time, 'last_time': last_time,
                   'tool_catalog': catalog, 'catalog_errors': catalog_errors})
    if catalog:
        discovered = catalog['discovered']
        advertised = catalog['advertised']
        omitted = catalog['omitted']
        if None not in (discovered, advertised, omitted):
            result['catalog_consistency'] = {
                'discovered': discovered,
                'omitted': omitted,
                'advertised_plus_omitted': advertised + omitted,
                'consistent': advertised + omitted == discovered,
            }
    result['errors'] = {
        'total': sum(by_event.values()),
        'by_event': dict(sorted(by_event.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_NAMES]),
        'by_component': dict(sorted(by_component.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_NAMES]),
        'recent': recent_errors[-max_errors:],
    }
    result['events'] = {
        'total': total,
        'by_name': dict(sorted(by_name.items(), key=lambda kv: (-kv[1], kv[0]))),
        'other': other,
        'recent': recent[-max_events:],
    }
    return result


