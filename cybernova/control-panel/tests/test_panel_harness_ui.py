# -*- coding: utf-8 -*-
"""Targeted tests: read-only harness diagnostics block inside the existing Overview UI."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

PANEL = Path(__file__).resolve().parents[1]
if str(PANEL) not in sys.path:
    sys.path.insert(0, str(PANEL))

import ring


class HarnessOverviewUiTest(unittest.TestCase):

    def setUp(self):
        self.html = (PANEL / 'web' / 'index.html').read_text(encoding='utf-8')
        self.js = (PANEL / 'web' / 'app.js').read_text(encoding='utf-8')

    def test_overview_markup_contains_harness_block(self):
        for element in ('harnessPanel', 'harnessState', 'harnessTools',
                        'harnessEvents', 'harnessErrors', 'harnessJournal', 'harnessList'):
            self.assertIn('id="%s"' % element, self.html)
        self.assertLess(self.html.index('id="harnessPanel"'), self.html.index('</main>'))

    def test_block_reuses_existing_design_classes(self):
        section = self.html[self.html.index('id="harnessPanel"'):self.html.index('</main>')]
        for cls in ('panel', 'section-head', 'stats', 'metric', 'event-list', 'pill'):
            self.assertIn(cls, section)

    def test_javascript_stays_in_app_js_for_csp(self):
        self.assertIn('function renderHarness', self.js)
        self.assertIn('renderHarness((data||{}).harness)', self.js)
        self.assertNotIn('renderHarness', self.html)

    def test_ui_reads_documented_snapshot_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            journal = Path(tmp) / 'journal.jsonl'
            journal.write_text(
                json.dumps({'event': 'tool_call', 'time': 1700000000,
                            'tool': 'ip_network_summary', 'ok': True}) + '\n'
                + json.dumps({'event': 'error', 'message': 'boom'}) + '\n',
                encoding='utf-8')
            snapshot = ring.snapshot(ring.Paths(diagnostics=Path(tmp)))
        harness = snapshot['harness']
        for key in ('available', 'tool_catalog', 'events', 'errors', 'files', 'reason'):
            self.assertIn(key, harness)
        self.assertIn('total', harness['events'])
        self.assertIn('total', harness['errors'])

    def test_no_secret_leak_in_rendered_source(self):
        """The UI must not inject credentials; journal secrets never reach static files."""
        for blob in (self.html, self.js):
            lowered = blob.lower()
            for needle in ('authorization:', 'bearer ', 'api_key=', 'secret'):
                self.assertNotIn(needle, lowered)


if __name__ == '__main__':
    unittest.main()
