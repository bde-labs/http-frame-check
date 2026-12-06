import unittest

from http_frame_check.headers import Field, parse_head

REQ = b"GET / HTTP/1.1\r\n"
RESP = b"HTTP/1.1 200 OK\r\n"


def found(head):
    return [(f.severity, f.code, f.where) for f in head.findings]


class StartLineTests(unittest.TestCase):
    def test_clean_request(self):
        head = parse_head(REQ + b"Host: example.test\r\nX-A:  b c \t\r\n\r\nrest", "request")
        self.assertEqual(found(head), [])
        self.assertEqual(head.method, "GET")
        self.assertEqual(head.minor, 1)
        self.assertEqual(head.fields, (Field("host", b"example.test", 2, 16), Field("x-a", b"b c", 3, 36)))
        self.assertEqual(head.body_offset, 51)

    def test_clean_response(self):
        head = parse_head(b"HTTP/1.0 404 Not \x80Found\r\n\r\n", "response")
        self.assertEqual(found(head), [])
        self.assertEqual((head.status, head.minor, head.method, head.body_offset), (404, 0, None, 27))

    def test_response_empty_reason(self):
        self.assertEqual(parse_head(b"HTTP/1.1 204 \r\n\r\n", "response").status, 204)

    def test_bad_request_lines(self):
        cases = [
            (b"GET  / HTTP/1.1", "method SP request-target SP HTTP-version"),
            (b"GET /", "method SP request-target SP HTTP-version"),
            (b"G(T / HTTP/1.1", "the method is not a token"),
            (b"GET /\x7f HTTP/1.1", "outside 0x21 to 0x7E"),
            (b"GET / HTTP/2.0", "this tool reads HTTP/1.x only"),
            (b"GET / http/1.1", "this tool reads HTTP/1.x only"),
        ]
        for line, words in cases:
            head = parse_head(line + b"\r\n\r\n", "request")
            self.assertEqual(found(head), [("error", "bad-start-line", "line 1 offset 0")], line)
            self.assertIn(words, head.findings[0].message)
            self.assertIsNone(head.body_offset)

    def test_bad_status_lines(self):
        cases = [
            (b"HTTP/1.1 200", "HTTP-version SP 3DIGIT SP reason-phrase"),
            (b"HTTP/1.1 20 OK", "HTTP-version SP 3DIGIT SP reason-phrase"),
            (b"HTTP/1.1  200 OK", "HTTP-version SP 3DIGIT SP reason-phrase"),
            (b"HTTP/1.1 200 O\x00K", "the reason-phrase has a control byte"),
            (b"HTTP/3 200 OK", "this tool reads HTTP/1.x only"),
            (b"HTTP/1.1 000 X", "the status code is outside 100 to 599"),
            (b"HTTP/1.1 600 X", "the status code is outside 100 to 599"),
            (b"", "this tool reads HTTP/1.x only"),
        ]
        for line, words in cases:
            head = parse_head(line + b"\r\n\r\n", "response")
            self.assertEqual(found(head)[0][:2], ("error", "bad-start-line"), line)
            self.assertIn(words, head.findings[0].message)
            self.assertIsNone(head.body_offset)

    def test_bad_start_line_message_shows_bytes(self):
        head = parse_head(b"GET\t/ HTTP/1.1\r\n\r\n", "request")
        self.assertTrue(head.findings[0].message.startswith('"GET\\t/ HTTP/1.1": '))

    def test_leading_empty_lines_in_request(self):
        head = parse_head(b"\r\n\n" + REQ + b"\r\n", "request")
        self.assertEqual(found(head), [("info", "leading-empty-line", "line 1 offset 0"),
                                       ("info", "bare-lf", "line 2 offset 2")])
        self.assertIn("2 empty lines before the request line", head.findings[0].message)
        self.assertEqual(head.method, "GET")

    def test_truncated_header_section(self):
        for data in (b"", REQ, REQ + b"Host: a\r\n", b"\r\n\r\n"):
            head = parse_head(data, "request")
            self.assertIn(("error", "truncated-header-section", "offset %d" % len(data)), found(head))
            self.assertIsNone(head.body_offset)


class LineEndTests(unittest.TestCase):
    def test_bare_lf_is_info_and_counted(self):
        head = parse_head(b"GET / HTTP/1.1\nHost: a\r\nX: 1\n\n", "request")
        self.assertEqual(found(head), [("info", "bare-lf", "line 1 offset 14")])
        self.assertIn("3 line ends in a bare LF", head.findings[0].message)
        self.assertEqual([f.name for f in head.fields], ["host", "x"])

    def test_bare_cr_is_error_and_replaced_with_sp(self):
        head = parse_head(REQ + b"Host: a\rX: 1\r\nY: \r2\r\n\r\n", "request")
        self.assertEqual(found(head), [("error", "bare-cr", "line 2 offset 23")])
        self.assertIn("2 bare CR bytes", head.findings[0].message)
        self.assertEqual(head.fields[0], Field("host", b"a X: 1", 2, 16))
        self.assertEqual(head.fields[1].value, b"2")


class FieldLineTests(unittest.TestCase):
    def test_space_before_colon(self):
        for kind, start, severity in (("request", REQ, "error"), ("response", RESP, "warning")):
            head = parse_head(start + b"Host \t: a\r\n\r\n", kind)
            self.assertEqual(found(head), [(severity, "space-before-colon", "line 2 offset %d" % (len(start) + 4))])
            self.assertEqual(head.fields[0].name, "host")

    def test_obs_fold(self):
        for kind, start, flag, severity in (("request", REQ, False, "error"), ("response", RESP, False, "warning"),
                                            ("request", REQ, True, "info")):
            head = parse_head(start + b"Host: a\r\n \t b \r\n\r\n", kind, flag)
            self.assertEqual(found(head), [(severity, "obs-fold", "line 3 offset %d" % (len(start) + 9))])
            self.assertEqual(head.fields[0].value, b"a b")

    def test_leading_whitespace_line_is_ignored(self):
        for kind, start, severity in (("request", REQ, "error"), ("response", RESP, "warning")):
            head = parse_head(start + b" Host: a\r\nX: 1\r\n\r\n", kind, True)
            self.assertEqual(found(head), [(severity, "leading-whitespace-line", "line 2 offset %d" % len(start))])
            self.assertEqual([f.name for f in head.fields], ["x"])

    def test_no_colon(self):
        head = parse_head(REQ + b"Host: a\r\nBad line\r\nX: 1\r\n\r\n", "request")
        self.assertEqual(found(head), [("error", "no-colon", "line 3 offset 25")])
        self.assertIn('"Bad line" has no colon', head.findings[0].message)
        self.assertEqual([f.name for f in head.fields], ["host", "x"])

    def test_bad_field_name(self):
        for name in (b"", b"Ho(st", b"H\x80"):
            head = parse_head(REQ + name + b": a\r\n\r\n", "request")
            self.assertEqual(found(head), [("error", "bad-field-name", "line 2 offset 16")], name)
            self.assertEqual(head.fields, ())

    def test_bad_field_value(self):
        head = parse_head(REQ + b"X:  a\x00b\x7f\r\n\r\n", "request")
        self.assertEqual(found(head), [("error", "bad-field-value", "line 2 offset 21")])
        self.assertEqual(head.findings[0].message, "byte 0x00 is not allowed in a field value (RFC 9110 Section 5.5)")
        self.assertEqual(head.fields[0].value, b"a\x00b\x7f")

    def test_bad_value_in_fold(self):
        head = parse_head(REQ + b"X: a\r\n  \x01\r\n\r\n", "request", True)
        self.assertEqual(found(head), [("info", "obs-fold", "line 3 offset 22"),
                                       ("error", "bad-field-value", "line 3 offset 24")])

    def test_fold_after_ignored_line_is_ignored(self):
        head = parse_head(REQ + b"Content-Length: 1\r\nbad\r\n 2\r\n\r\n", "request")
        self.assertEqual(found(head), [("error", "no-colon", "line 3 offset 35"), ("error", "obs-fold", "line 4 offset 40")])
        self.assertIn("continues a line that was ignored, so it is ignored too", head.findings[1].message)
        self.assertEqual(head.fields, (Field("content-length", b"1", 2, 16),))
        head = parse_head(REQ + b"b(d: 1\r\n x\r\nA: 1\r\n y\r\n\r\n", "request")
        self.assertEqual([c for _, c, _ in found(head)], ["bad-field-name", "obs-fold", "obs-fold"])
        self.assertEqual(head.fields, (Field("a", b"1 y", 4, 28),))

    def test_maximum_size_fold(self):
        data = REQ + b"A: x\r\n" + b" y\r\n" * 262000 + b"\r\n"
        self.assertLess(len(data), 1048576)
        head = parse_head(data, "request", True)
        self.assertEqual(len(head.fields[0].value), 1 + 2 * 262000)
        self.assertEqual(len(head.findings), 262000)

    def test_obs_text_value_is_allowed(self):
        self.assertEqual(found(parse_head(REQ + b"X: \x80\xff\t!\r\n\r\n", "request")), [])


class RepeatedFieldTests(unittest.TestCase):
    def test_repeated_content_length(self):
        head = parse_head(RESP + b"Content-Length: 3\r\nX: y\r\ncontent-length: 3\r\n\r\n", "response")
        self.assertEqual(found(head), [("warning", "repeated-content-length", "line 4 offset 42")])
        self.assertIn("2 Content-Length field lines", head.findings[0].message)

    def test_repeated_transfer_encoding(self):
        head = parse_head(RESP + b"Transfer-Encoding: gzip\r\nTRANSFER-ENCODING: chunked\r\n\r\n", "response")
        self.assertEqual(found(head), [("info", "repeated-transfer-encoding", "line 3 offset 42")])

    def test_te_in_http10(self):
        head = parse_head(b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", "request")
        self.assertEqual(found(head), [("error", "te-in-http10", "line 2 offset 17")])
        head = parse_head(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", "request")
        self.assertEqual(found(head), [])


if __name__ == "__main__":
    unittest.main()
