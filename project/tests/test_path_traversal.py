import unittest
from pathlib import Path

from project.documents.storage import read_document, write_document
from project.tests.base import BaseTestCase


class PathTraversalTests(BaseTestCase):
    def test_path_identifiers_and_symlink_escape_are_rejected(self):
        with self.assertRaises(ValueError):
            read_document('../path_traversal_sentinel.txt')

        storage_root = Path(self._storage_path)
        sentinel = Path(self._storage_path).parent / f'{storage_root.name}-synthetic-sentinel.txt'
        sentinel.write_text('Synthetic sentinel outside storage root.', encoding='utf-8')
        symlink_id = 'c' * 32
        link = storage_root / f'{symlink_id}.txt'
        try:
            link.symlink_to(sentinel)
        except (NotImplementedError, OSError):
            self.skipTest('Symlink creation is not available on this platform.')
        try:
            with self.assertRaises(ValueError):
                read_document(symlink_id)
        finally:
            link.unlink(missing_ok=True)
            sentinel.unlink(missing_ok=True)

    def test_generated_storage_id_round_trips_legitimate_content(self):
        content = 'Ordinary synthetic text — path policy must permit this.'
        storage_id = write_document(content)
        self.assertEqual(read_document(storage_id).decode('utf-8'), content)


if __name__ == '__main__':
    unittest.main()
