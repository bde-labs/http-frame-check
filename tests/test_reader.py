import io
import unittest

from http_frame_check import reader
from http_frame_check.findings import Finding, MAX_PER_CODE, finish, show_bytes


def opener_for(data):
    def opener(path, mode):
        return io.BytesIO(data)
    return opener


def failing_opener(path, mode):
    raise OSError("no such file")


class ReaderTests(unittest.TestCase):
    def test_unescape_all_escapes(self):
        self.assertEqual(reader.unescape(b"a\\r\\n\\t\\\\\\x00\\xfF\nb"), b"a\r\n\t\\\x00\xffb")

    def test_unescape_drops_literal_lf(self):
        self.assertEqual(reader.unescape(b"GET / HTTP/1.1\\r\\n\n\\r\\n\n"), b"GET / HTTP/1.1\r\n\r\n")

    def test_unescape_bad_escapes(self):
        for text in (b"\\q", b"\\", b"\\x4", b"\\xg0", b"ab\\x"):
            with self.assertRaises(reader.InputError) as ctx:
                reader.unescape(text)
            self.assertIn("bad escape at offset", ctx.exception.reason)

    def test_unescape_rejects_literal_control_and_high_bytes(self):
        for text, offset in ((b"a\rb", 1), (b"\tx", 0), (b"ab\x80", 2), (b"\x7f", 0)):
            with self.assertRaises(reader.InputError) as ctx:
                reader.unescape(text)
            self.assertEqual(ctx.exception.reason,
                             "byte 0x%02X at offset %d of the escaped text; write it as \\xNN" % (text[offset], offset))

    def test_unescape_size_limit(self):
        self.assertEqual(len(reader.unescape(b"a" * reader.MAX_BYTES)), reader.MAX_BYTES)
        with self.assertRaises(reader.InputError) as ctx:
            reader.unescape(b"a" * (reader.MAX_BYTES + 1))
        self.assertEqual(ctx.exception.reason, "the message is longer than 1048576 bytes")

    def test_read_file_raw_keeps_bytes(self):
        data = b"HTTP/1.1 200 OK\r\n\r\n\x00\xff\\r"
        self.assertEqual(reader.read_file("m.bin", False, opener_for(data)), data)

    def test_read_file_escaped(self):
        self.assertEqual(reader.read_file("m.txt", True, opener_for(b"a\\r\\n\n")), b"a\r\n")

    def test_read_file_limits(self):
        with self.assertRaises(reader.InputError) as ctx:
            reader.read_file("big.bin", False, opener_for(b"a" * (reader.MAX_BYTES + 1)))
        self.assertEqual(ctx.exception.reason, "the file \"big.bin\" has more than 1048576 bytes")
        with self.assertRaises(reader.InputError) as ctx:
            reader.read_file("big.txt", True, opener_for(b"a" * (reader.MAX_BYTES * 4 + 1)))
        self.assertEqual(ctx.exception.reason, "the file \"big.txt\" has more than 4194304 bytes")

    def test_read_file_unreadable(self):
        with self.assertRaises(reader.InputError) as ctx:
            reader.read_file("missing\n.bin", False, failing_opener)
        self.assertEqual(ctx.exception.reason, "cannot read the file \"missing\\n.bin\"")

    def test_input_error_is_not_value_error(self):
        self.assertFalse(issubclass(reader.InputError, ValueError))


class FindingsTests(unittest.TestCase):
    def test_show_bytes(self):
        self.assertEqual(show_bytes(b"a\\\r\n\t\x00\x7f\xff~ "), "a\\\\\\r\\n\\t\\x00\\x7f\\xff~ ")

    def test_finish_orders_and_caps(self):
        found = [Finding("info", "i", "x", "m"), Finding("warning", "w", "x", "m")]
        found += [Finding("error", "e", "x", "m")] * (MAX_PER_CODE + 3)
        done = finish(found)
        self.assertEqual([f.severity for f in done][:MAX_PER_CODE], ["error"] * MAX_PER_CODE)
        self.assertEqual(done[MAX_PER_CODE], Finding("warning", "w", "x", "m"))
        self.assertEqual(done[-1], Finding("info", "more-findings", "e", "3 more error e findings are not shown"))
        self.assertEqual(len(done), MAX_PER_CODE + 3)


if __name__ == "__main__":
    unittest.main()
