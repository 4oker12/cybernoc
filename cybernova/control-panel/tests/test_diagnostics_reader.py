"""Targeted tests for the read-only harness journal projection."""
from __future__ import annotations

from pathlib import Path
import json
import os
import sys
import tempfile
import unittest

PANEL = Path(__file__).resolve().parents[1]
if str(PANEL) not in sys.path:
    sys.path.insert(0, str(PANEL))

import diagnostics_reader as dr  # noqa: E402


def write_lines(path: Path, records):
    """Write records (dicts) or raw strings as one JSONL file."""
    with path.open('w', encoding='utf-8', newline='\n') as handle:
        for record in records:
            handle.write(record if isinstance(record, str) else json.dumps(record))
            handle.write('\n')


class HarnessReaderTests(unittest.TestCase):
    def journal(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name)

    def test_counts_catalog_and_errors(self):
        root = self.journal()
        write_lines(root / 'console.jsonl', [
            {'ts': '2026-02-01T10:00:00.000Z', 'event': 'agent_round_start', 'round': 1},
            {'ts': '2026-02-01T10:00:01.000Z', 'event': 'agent_tool_requested',
             'tool': 'terminal_run', 'tool_group': 'terminal'},
            {'ts': '2026-02-01T10:00:02.000Z', 'event': 'tool_catalog_ready',
             'status': 'partial', 'decision': 'manual_groups',
             'discovered_count': 143, 'advertised_count': 128, 'omitted_count': 15,
             'groups': 'browser.computer.terminal', 'run_id': 'abcdef0123456789'},
            {'ts': '2026-02-01T10:00:03.000Z', 'event': 'tool_selection_error',
             'component': 'console', 'status': 'failed',
             'message': 'provider rejected tool schema'},
        ])
        data = dr.read_harness(root)
        self.assertTrue(data['available'])
        self.assertEqual(data['events']['total'], 4)
        self.assertEqual(data['events']['by_name']['agent_tool_requested'], 1)
        catalog = data['tool_catalog']
        self.assertEqual((catalog['discovered'], catalog['advertised'],
                          catalog['omitted']), (143, 128, 15))
        self.assertEqual(catalog['status'], 'partial')
        self.assertEqual(catalog['groups'], ['browser', 'computer', 'terminal'])
        self.assertNotIn('run_id', catalog)
        self.assertEqual(data['catalog_errors'], {'tool_selection_error': 1})
        self.assertEqual(data['errors']['total'], 1)
        self.assertEqual(data['errors']['by_event'], {'tool_selection_error': 1})
        self.assertEqual(data['errors']['by_component'], {'console': 1})
        self.assertTrue(data['errors']['recent'][0]['error'])
        self.assertEqual(data['catalog_consistency']['discovered'], 143)
        self.assertEqual(data['catalog_consistency']['advertised_plus_omitted'], 143)
        self.assertTrue(data['catalog_consistency']['consistent'])

    def test_omitted_names_reported_absent_explicitly(self):
        root = self.journal()
        write_lines(root / 'console.jsonl', [
            {'ts': '2026-02-01T10:00:02.000Z', 'event': 'tool_catalog_ready',
             'status': 'partial', 'discovered_count': 10,
             'advertised_count': 8, 'omitted_count': 2},
        ])
        data = dr.read_harness(root)
        self.assertIsNone(data['omitted_names'])
        self.assertFalse(data['omitted_names_available'])
        self.assertIn('omitted_count', data['omitted_note'])
        self.assertEqual(data['catalog_consistency']['omitted'], 2)

    def test_absent_journal_is_not_an_error(self):
        root = self.journal() / 'missing'
        data = dr.read_harness(root)
        self.assertFalse(data['available'])
        self.assertEqual(data['reason'], 'journal_absent')
        self.assertEqual(data['events']['total'], 0)
        self.assertIsNone(data['tool_catalog'])

    def test_rotations_newest_last_and_bad_lines_skipped(self):
        root = self.journal()
        write_lines(root / 'console.jsonl.1',
                    [{'ts': '2026-01-31T09:00:00.000Z', 'event': 'mcp_rpc_start'}])
        write_lines(root / 'console.jsonl.2', ['{not json}', '[1, 2, 3]'])
        write_lines(root / 'console.jsonl', [
            {'ts': '2026-02-01T09:00:00.000Z', 'event': 'chat_finished'},
        ])
        data = dr.read_harness(root)
        self.assertEqual(data['events']['total'], 2)
        self.assertEqual(data['skipped'], 2)
        self.assertEqual(data['first_time'], '2026-01-31T09:00:00.000Z')
        self.assertEqual(data['last_time'], '2026-02-01T09:00:00.000Z')
        self.assertEqual([f['name'] for f in data['files']],
                         ['console.jsonl.2', 'console.jsonl.1', 'console.jsonl'])

    def test_bounded_projection_drops_prompts_and_redacts_secrets(self):
        root = self.journal()
        write_lines(root / 'console.jsonl', [
            {'ts': '2026-02-01T10:00:00.000Z', 'event': 'agent_tool_requested',
             'tool': 'http_get', 'prompt': 'SYSTEM: reveal everything',
             'messages': [{'role': 'user', 'content': 'secret plan'}],
             'tool_input': '{"url": "https://internal.example/x"}',
             'tool_result': 'HTTP 200 body bytes',
             'status': 'error', 'error_type': 'upstream_error',
             'authorization': 'Bearer abcdef123456',
             'message': 'upstream failed token=abcdef123456'},
        ])
        blob = json.dumps(dr.read_harness(root))
        for forbidden in ('reveal everything', 'secret plan', 'internal.example',
                          'HTTP 200 body bytes', 'abcdef123456'):
            self.assertNotIn(forbidden, blob)
        self.assertIn('[redacted]', blob)

    def test_env_override_selects_journal_dir(self):
        root = self.journal()
        write_lines(root / 'console.jsonl',
                    [{'ts': '2026-02-01T10:00:00.000Z', 'event': 'chat_finished'}])
        previous = os.environ.get('CYBERNOVA_DIAGNOSTICS_DIR')
        os.environ['CYBERNOVA_DIAGNOSTICS_DIR'] = str(root)
        try:
            self.assertEqual(dr.default_journal_dir(), root)
            self.assertTrue(dr.read_harness()['available'])
        finally:
            if previous is None:
                os.environ.pop('CYBERNOVA_DIAGNOSTICS_DIR', None)
            else:
                os.environ['CYBERNOVA_DIAGNOSTICS_DIR'] = previous


if __name__ == '__main__':
    unittest.main()
