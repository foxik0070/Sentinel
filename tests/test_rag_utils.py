"""509/511/512/513/514/515: RAG and context compression.

Common reason: the model has a limited window. Every needless token (a repeated
line, a duplicate chunk, unrelated text) pushes out something useful.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import rag_utils as ru

NOW = datetime(2026, 7, 31, 12, 0, 0, tzinfo=timezone.utc)


class TestCompressLines(unittest.TestCase):
    def test_identical_lines_collapsed(self):
        out = ru.compress_lines(['ERROR: timeout'] * 50)
        self.assertIn('50×', out)
        self.assertLess(len(out), 100)

    def test_varying_numbers_still_collapse(self):
        """Lines differing only by a number carry the same information."""
        out = ru.compress_lines([f'conn {i} refused from 10.0.0.{i}' for i in range(30)])
        self.assertIn('30×', out)

    def test_timestamps_ignored(self):
        lines = [f'2026-07-31T12:00:{i:02d} disk error' for i in range(20)]
        self.assertIn('20×', ru.compress_lines(lines))

    def test_first_occurrence_kept_verbatim(self):
        """Concrete numbers from the first occurrence must not be lost."""
        out = ru.compress_lines(['disk 97% full on /var'] * 10)
        self.assertIn('97%', out)
        self.assertIn('/var', out)

    def test_few_repeats_not_collapsed(self):
        out = ru.compress_lines(['a', 'a'])
        self.assertNotIn('×', out)
        self.assertEqual(out, 'a\na')

    def test_distinct_lines_preserved(self):
        lines = ['disk full', 'network down', 'service failed']
        self.assertEqual(ru.compress_lines(lines), "\n".join(lines))

    def test_order_preserved(self):
        lines = ['start'] + ['spam'] * 10 + ['end']
        out = ru.compress_lines(lines)
        self.assertLess(out.index('start'), out.index('spam'))
        self.assertLess(out.index('spam'), out.index('end'))

    def test_interleaved_runs(self):
        out = ru.compress_lines(['a'] * 5 + ['b'] * 5 + ['a'] * 5)
        self.assertEqual(out.count('×'), 3)

    def test_ratio_measured(self):
        lines = ['ERROR: timeout'] * 50
        self.assertGreater(ru.compression_ratio(lines, ru.compress_lines(lines)), 0.8)

    def test_empty(self):
        for v in (None, [], ['']):
            self.assertIsInstance(ru.compress_lines(v), str)


class TestExactTerms(unittest.TestCase):
    def test_service_name(self):
        self.assertIn('nginx.service', ru.exact_terms('why did nginx.service crash'))

    def test_path(self):
        self.assertIn('/var/log/syslog', ru.exact_terms('error in /var/log/syslog'))

    def test_error_code(self):
        self.assertIn('502', ru.exact_terms('server returns 502'))

    def test_hostname_with_digit(self):
        self.assertIn('node02', ru.exact_terms('problem on node02'))

    def test_plain_words_not_exact(self):
        self.assertEqual(ru.exact_terms('why does it not work'), [])

    def test_empty(self):
        for v in ('', None):
            self.assertEqual(ru.exact_terms(v), [])


class TestHybridRank(unittest.TestCase):
    def test_keyword_match_promotes(self):
        """'error 502' and 'error 404' are close as vectors, but a different problem."""
        cands = [{'doc': 'generic server error', 'distance': 0.30},
                 {'doc': 'HTTP 502 bad gateway on nginx', 'distance': 0.40}]
        self.assertIn('502', ru.hybrid_rank('error 502', cands)[0]['doc'])

    def test_keyword_does_not_override_distance(self):
        """A matching number must not win without context."""
        cands = [{'doc': 'relevant text about disks', 'distance': 0.10},
                 {'doc': 'a completely different topic 502', 'distance': 0.95}]
        self.assertIn('disks', ru.hybrid_rank('disk 502', cands)[0]['doc'])

    def test_no_exact_terms_keeps_vector_order(self):
        cands = [{'doc': 'a', 'distance': 0.5}, {'doc': 'b', 'distance': 0.2}]
        self.assertEqual(ru.hybrid_rank('generic question', cands)[0]['doc'], 'b')

    def test_missing_distance_tolerated(self):
        self.assertTrue(ru.hybrid_rank('x', [{'doc': 'text'}]))

    def test_malformed_skipped(self):
        self.assertEqual(ru.hybrid_rank('x', [None, 'str', {}, {'doc': ''}]), [])


class TestRerank(unittest.TestCase):
    def test_word_overlap_helps(self):
        cands = [{'doc': 'unrelated chatter', 'distance': 0.30},
                 {'doc': 'disk is full delete logs', 'distance': 0.35}]
        self.assertIn('disk', ru.rerank('full disk logs', cands)[0]['doc'])

    def test_top_n_respected(self):
        cands = [{'doc': f'text {i}', 'distance': 0.1 * i} for i in range(20)]
        self.assertEqual(len(ru.rerank('text', cands, top_n=3)), 3)

    def test_empty(self):
        self.assertEqual(ru.rerank('x', []), [])


class TestCitations(unittest.TestCase):
    def test_built_from_candidates(self):
        c = ru.build_citations([{'doc': 'disk je plný', 'distance': 0.2, 'source': 'kb'}])
        self.assertEqual(c[0]['n'], 1)
        self.assertIn('disk', c[0]['excerpt'])
        self.assertTrue(c[0]['id'])

    def test_stable_id(self):
        a = ru.build_citations([{'doc': 'stejný text'}])
        b = ru.build_citations([{'doc': 'stejný text'}])
        self.assertEqual(a[0]['id'], b[0]['id'])

    def test_note_formatting(self):
        note = ru.citations_note(ru.build_citations([{'doc': 'obsah kb', 'source': 'kb'}]))
        self.assertIn('Zdroje', note)
        self.assertIn('obsah kb', note)

    def test_empty_note(self):
        self.assertEqual(ru.citations_note([]), '')

    def test_malformed_skipped(self):
        self.assertEqual(ru.build_citations([None, {}, {'doc': ''}]), [])


class TestDedupe(unittest.TestCase):
    def test_exact_duplicates_removed(self):
        self.assertEqual(len(ru.dedupe_chunks(['a', 'a', 'a'])), 1)

    def test_whitespace_variants_are_duplicates(self):
        self.assertEqual(len(ru.dedupe_chunks(['disk  full', 'DISK full', ' disk full '])), 1)

    def test_distinct_kept(self):
        self.assertEqual(len(ru.dedupe_chunks(['a', 'b'])), 2)

    def test_order_preserved(self):
        self.assertEqual(ru.dedupe_chunks(['first', 'second', 'first']), ['first', 'second'])

    def test_empty_dropped(self):
        self.assertEqual(ru.dedupe_chunks(['', '   ', None]), [])


class TestExpireLearned(unittest.TestCase):
    def e(self, text, days_ago=0):
        return {'text': text, 'at': (NOW - timedelta(days=days_ago)).isoformat()}

    def test_old_dropped(self):
        kept, dropped = ru.expire_learned([self.e('old', 999)], now=NOW)
        self.assertEqual(kept, [])
        self.assertEqual(dropped[0]['reason'], 'příliš staré')

    def test_recent_kept(self):
        kept, _ = ru.expire_learned([self.e('new', 1)], now=NOW)
        self.assertEqual(len(kept), 1)

    def test_over_limit_drops_oldest(self):
        entries = [self.e(f'e{i}', days_ago=i) for i in range(10)]
        kept, dropped = ru.expire_learned(entries, max_entries=5, now=NOW)
        self.assertEqual(len(kept), 5)
        self.assertIn('e0', [k['text'] for k in kept])       # the newest stayed
        self.assertNotIn('e9', [k['text'] for k in kept])    # the oldest is gone

    def test_missing_timestamp_kept(self):
        kept, _ = ru.expire_learned([{'text': 'no date'}], now=NOW)
        self.assertEqual(len(kept), 1)

    def test_malformed_skipped(self):
        kept, _ = ru.expire_learned([None, 'x', {}, {'text': ''}], now=NOW)
        self.assertEqual(kept, [])


class TestSplitByStructure(unittest.TestCase):
    DOC = """# Disk full
When space runs out, check df -h and find the largest directories.
Then delete old logs.

# Service did not start
Check systemctl status and journalctl -u.
The most common cause is a configuration error.
"""

    def test_splits_on_headings(self):
        chunks = ru.split_by_structure(self.DOC)
        self.assertEqual(len(chunks), 2)

    def test_section_stays_together(self):
        """A fixed length cuts a procedure in the middle; a section keeps it together."""
        chunks = ru.split_by_structure(self.DOC)
        disk = next(c for c in chunks if 'Disk full' in c)
        self.assertIn('df -h', disk)
        self.assertIn('delete old logs', disk)

    def test_uppercase_heading_recognised(self):
        doc = "DISK PROBLEMS:\n" + "text " * 20 + "\nNETWORK PROBLEMS:\n" + "other " * 20
        self.assertGreaterEqual(len(ru.split_by_structure(doc)), 2)

    def test_long_section_is_split(self):
        doc = "# Large section\n" + "\n\n".join(["paragraph " * 60] * 10)
        for c in ru.split_by_structure(doc):
            self.assertLessEqual(len(c), ru.MAX_CHUNK_LEN * 2)

    def test_short_tail_merged(self):
        chunks = ru.split_by_structure(self.DOC + "\n# X\nshort")
        self.assertNotIn('short', [c.strip() for c in chunks])

    def test_empty(self):
        for v in ('', None):
            self.assertEqual(ru.split_by_structure(v), [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
