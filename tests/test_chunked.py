import unittest

from http_frame_check.chunked import decode

END = b"0\r\n\r\n"


def found(result):
    return [(f.severity, f.code, f.where) for f in result.findings]


class CleanChunkedTests(unittest.TestCase):
    def test_two_chunks(self):
        result = decode(b"3\r\nabc\r\nA\r\n0123456789\r\n" + END)
        self.assertEqual(found(result), [])
        self.assertEqual((result.data_length, result.chunks, result.extra_bytes), (13, 2, 0))

    def test_empty_body(self):
        result = decode(END)
        self.assertEqual((result.data_length, result.chunks, result.findings), (0, 0, ()))

    def test_leading_zeros_and_mixed_case(self):
        result = decode(b"000aF\r\n" + b"x" * 0xAF + b"\r\n00\r\n\r\n")
        self.assertEqual((found(result), result.data_length), ([], 0xAF))

    def test_valid_extensions_are_ignored(self):
        data = b"3 ;a\r\nabc\r\n3;b = c;d=\"x\\\"y\";e\r\nabc\r\n0;last\t=\t\"\"\r\n\r\n"
        result = decode(data)
        self.assertEqual(found(result), [("info", "chunk-ext-ignored", "offset 0")])
        self.assertEqual(result.findings[0].message, "5 chunk extensions ignored (RFC 9112 Section 7.1.1)")
        self.assertEqual(result.data_length, 6)

    def test_trailer_fields(self):
        result = decode(b"1\r\na\r\n0\r\nX-Sum: 1\r\nY:\r\n\r\n", 100)
        self.assertEqual(found(result), [("info", "trailer-fields", "offset 100")])
        self.assertEqual(result.findings[0].message, "2 trailer fields after the last chunk (RFC 9112 Section 7.1.2)")

    def test_extra_bytes_after_message(self):
        result = decode(b"1\r\na\r\n" + END + b"GET / HTTP/1.1\r\n\r\n", 10)
        self.assertEqual(found(result), [("warning", "extra-bytes-after-message", "offset 21")])
        self.assertEqual(result.findings[0].message, "18 bytes follow the end of the message; "
                                                     "they could be a second message or a smuggled one")
        self.assertEqual((result.data_length, result.extra_bytes), (1, 18))


class BadChunkSizeTests(unittest.TestCase):
    def check(self, line, where, words):
        result = decode(line + b"\r\nabc\r\n" + END)
        self.assertEqual(found(result), [("error", "bad-chunk-size", where)], line)
        self.assertEqual(result.findings[0].message, words + "; chunk-size is 1*HEXDIG (RFC 9112 Section 7.1)")
        self.assertIsNone(result.data_length)

    def test_plus_sign(self):
        self.check(b"+3", "offset 0", "a plus sign before the chunk size")

    def test_minus_sign(self):
        self.check(b"-0", "offset 0", "a minus sign before the chunk size")

    def test_leading_space_and_tab(self):
        self.check(b" 3", "offset 0", "whitespace before the chunk size")
        self.check(b"\t3", "offset 0", "whitespace before the chunk size")

    def test_trailing_space_and_tab(self):
        self.check(b"3 ", "offset 1", "whitespace after the chunk size with no extension after it")
        self.check(b"3 \t", "offset 1", "whitespace after the chunk size with no extension after it")

    def test_hex_prefix(self):
        self.check(b"0x3", "offset 1", "a 0x prefix")
        self.check(b"0X3", "offset 1", "a 0x prefix")

    def test_underscore(self):
        self.check(b"3_0", "offset 1", "an underscore in the chunk size")

    def test_empty_size(self):
        self.check(b"", "offset 0", "the chunk size is empty")

    def test_other_bytes(self):
        self.check(b"g", "offset 0", "byte 0x67 where the chunk size must start")
        self.check(b"3g", "offset 1", "byte 0x67 after the hex digits")
        self.check(b"10x3", "offset 2", "byte 0x78 after the hex digits")
        self.check(b"3 ,a", "offset 2", "byte 0x2C after the hex digits")


class OtherErrorTests(unittest.TestCase):
    def test_bad_chunk_ext(self):
        for line, offset in ((b"3;", 2), (b"3; =a", 3), (b"3;a=", 4), (b"3;a=\"x", 4), (b"3;a ", 3),
                             (b"3;a;", 4), (b"3;a=b c", 6), (b"3;a=\"\x01\"", 4), (b"3;a=\"\\", 4)):
            result = decode(line + b"\r\nabc\r\n" + END)
            self.assertEqual(found(result), [("error", "bad-chunk-ext", "offset %d" % offset)], line)
            self.assertIsNone(result.data_length)

    def test_chunk_larger_than_message(self):
        result = decode(b"FFFFFFFFFFFFFFFFFF\r\nabc\r\n" + END)
        self.assertEqual(found(result), [("error", "chunk-larger-than-message", "offset 0")])
        self.assertEqual(result.findings[0].message,
                         "chunk size 0xFFFFFFFFFFFFFFFFFF is larger than the 1048576-byte limit of this tool; "
                         "it is read as an exact number, with no overflow (RFC 9112 Section 7.1)")
        result = decode(b"100001\r\nabc\r\n")
        self.assertEqual(found(result), [("error", "chunk-larger-than-message", "offset 0")])
        result = decode(b"1" * 5000 + b"\r\n")
        self.assertTrue(result.findings[0].message.startswith("chunk size 0x" + "1" * 40 + "... is larger"))

    def test_truncated_inside_chunk_data(self):
        result = decode(b"a\r\nabc", 7)
        self.assertEqual(found(result), [("error", "truncated-chunk", "offset 13")])
        self.assertEqual(result.findings[0].message, "the chunk needs 10 data bytes but only 3 remain; 7 bytes are missing")

    def test_truncated_before_data_crlf(self):
        for data, words in ((b"3\r\nabc", "2 bytes are missing"), (b"3\r\nabc\r", "1 byte is missing")):
            result = decode(data)
            self.assertEqual(found(result), [("error", "truncated-chunk", "offset %d" % len(data))])
            self.assertEqual(result.findings[0].message,
                             "the input ends before the CRLF after the chunk data; " + words)

    def test_truncated_size_line_and_trailer(self):
        self.assertEqual(decode(b"3").findings[0].message, "the input ends inside a chunk-size line")
        for data in (b"0\r\n", b"0\r\nX: 1\r\n"):
            result = decode(data)
            self.assertEqual(found(result), [("error", "truncated-chunk", "offset %d" % len(data))])
            self.assertEqual(result.findings[0].message,
                             "the input ends inside the trailer section, before the final CRLF")

    def test_chunk_line_not_crlf(self):
        for data, offset in ((b"3\nabc\r\n0\r\n\r\n", 1), (b"\n", 0), (b"0\r\n\n", 3), (b"0\r\nX: 1\n\r\n", 7)):
            result = decode(data)
            self.assertEqual(found(result), [("error", "chunk-line-not-crlf", "offset %d" % offset)], data)

    def test_chunk_data_not_crlf(self):
        for data in (b"3\r\nabcd\r\n" + END, b"3\r\nabc\n0\r\n\r\n"):
            result = decode(data)
            self.assertEqual(found(result), [("error", "chunk-data-not-crlf", "offset 6")], data)

    def test_bad_trailer_line(self):
        for line in (b"X : 1", b"No colon", b" X: 1", b"X: \x00", b": 1"):
            result = decode(b"0\r\n" + line + b"\r\nY: 2\r\n\r\n")
            self.assertEqual(found(result), [("error", "bad-trailer-line", "offset 3"),
                                             ("info", "trailer-fields", "offset 0")], line)
            self.assertIsNone(result.data_length)


if __name__ == "__main__":
    unittest.main()
