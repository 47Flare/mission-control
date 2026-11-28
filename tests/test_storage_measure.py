import stat
import unittest
from types import SimpleNamespace

from storage_measure import measure_directory_fd


DEVICE = 7


class SyntheticTree:
    """A descriptor tree fixture that exposes no filesystem paths."""
    def __init__(self, *, errors=None, tick=None):
        self.entries = {10: []}
        self.stats = {}
        self.next_fd = 11
        self.closed = []
        self.errors = errors or {}
        self.tick = tick or [0.0]

    def add_directory(self, parent, name, *, device=DEVICE):
        fd = self.next_fd
        self.next_fd += 1
        self.entries.setdefault(parent, []).append(name)
        self.entries[fd] = []
        self.stats[(parent, name)] = SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o755, st_dev=device, st_ino=fd,
            st_blocks=1, st_nlink=1)
        return fd

    def add_file(self, parent, name, blocks, *, inode=None, links=1, device=DEVICE):
        self.entries.setdefault(parent, []).append(name)
        self.stats[(parent, name)] = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644, st_dev=device,
            st_ino=inode if inode is not None else self.next_fd,
            st_blocks=blocks, st_nlink=links)
        self.next_fd += 1

    def add_other(self, parent, name, mode, *, device=DEVICE):
        self.entries.setdefault(parent, []).append(name)
        self.stats[(parent, name)] = SimpleNamespace(
            st_mode=mode, st_dev=device, st_ino=self.next_fd,
            st_blocks=0, st_nlink=1)
        self.next_fd += 1

    def listdir(self, fd):
        if fd in self.errors:
            raise PermissionError("synthetic inaccessible directory")
        return list(self.entries[fd])

    def stat_at(self, name, fd):
        return self.stats[(fd, name)]

    def open_dir(self, name, fd):
        return next(child for child in self.entries if child != fd
                    and self.stats.get((fd, name), None)
                    and self.stats[(fd, name)].st_ino == child)

    def close(self, fd):
        self.closed.append(fd)

    def measure(self, **kwargs):
        return measure_directory_fd(
            10, DEVICE, iterdir=lambda fd: iter(self.listdir(fd)), stat_at=self.stat_at,
            open_directory=self.open_dir, close_fd=self.close,
            monotonic=lambda: self.tick[0],
            now=lambda: __import__("datetime").datetime(2026, 11, 28,
                tzinfo=__import__("datetime").timezone.utc), **kwargs)


class StorageMeasureTests(unittest.TestCase):
    def test_empty_tree_is_complete_zero(self):
        tree = SyntheticTree()
        result = tree.measure()
        self.assertEqual(result["completeness"], "complete")
        self.assertEqual(result["usage_bytes"], 0)
        self.assertIsNone(result["error_code"])

    def test_nested_files_measure_allocated_blocks_and_no_names(self):
        tree = SyntheticTree()
        directory = tree.add_directory(10, ".hidden-name")
        tree.add_file(directory, "private-config.env", 2)
        tree.add_file(10, "empty", 0)
        result = tree.measure()
        self.assertEqual(result["usage_bytes"], 1024)
        self.assertEqual(result["completeness"], "complete")
        self.assertNotIn("private-config.env", str(result))
        self.assertEqual(tree.closed, [directory])

    def test_symlinks_mounts_and_special_files_are_skipped_as_partial(self):
        tree = SyntheticTree()
        tree.add_file(10, "normal", 1)
        tree.add_other(10, "link", stat.S_IFLNK | 0o777)
        tree.add_file(10, "foreign-device", 40, device=99)
        tree.add_other(10, "socket", stat.S_IFSOCK | 0o777)
        result = tree.measure()
        self.assertEqual(result["usage_bytes"], 512)
        self.assertEqual(result["completeness"], "partial")
        self.assertIsNotNone(result["error_code"])

    def test_unreadable_subdirectory_is_partial_with_known_subtotal(self):
        tree = SyntheticTree(errors={11})
        child = tree.add_directory(10, "nested")
        tree.add_file(10, "known", 3)
        tree.errors.add(child)
        result = tree.measure()
        self.assertEqual(result["usage_bytes"], 1536)
        self.assertEqual(result["completeness"], "partial")
        self.assertEqual(result["error_code"], "directory_unavailable")

    def test_timeout_and_node_limit_return_partial_not_zero(self):
        tree = SyntheticTree(tick=[0.0])
        tree.add_file(10, "one", 1)
        tree.add_file(10, "two", 1)
        clock = iter([0.0, 0.0, 2.0])
        timed = measure_directory_fd(
            10, DEVICE, iterdir=lambda fd: iter(tree.listdir(fd)), stat_at=tree.stat_at,
            open_directory=tree.open_dir, close_fd=tree.close,
            monotonic=lambda: next(clock), max_seconds=1)
        limited = tree.measure(max_nodes=1)
        self.assertEqual(timed["completeness"], "partial")
        self.assertEqual(timed["error_code"], "measurement_timeout")
        self.assertEqual(limited["completeness"], "partial")
        self.assertEqual(limited["error_code"], "measurement_node_limit")

    def test_hardlinks_are_counted_once_inside_canonical_tree(self):
        tree = SyntheticTree()
        tree.add_file(10, "first", 4, inode=88, links=2)
        tree.add_file(10, "second", 4, inode=88, links=2)
        result = tree.measure()
        self.assertEqual(result["usage_bytes"], 2048)
        self.assertEqual(result["completeness"], "complete")

    def test_root_unavailable_is_null_not_zero(self):
        tree = SyntheticTree(errors={10})
        result = tree.measure()
        self.assertIsNone(result["usage_bytes"])
        self.assertEqual(result["completeness"], "unavailable")


if __name__ == "__main__":
    unittest.main()
