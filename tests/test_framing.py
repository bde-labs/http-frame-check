import unittest

from http_frame_check.framing import decide, parse_codings, parse_length

CHUNKED = b"3\r\nabc\r\n0\r\n\r\n"


def response(fields, body=b"", status=b"200 OK"):
    return b"HTTP/1.1 " + status + b"\r\n" + fields + b"\r\n" + body


def request(fields, body=b"", method=b"POST", version=b"HTTP/1.1"):
    return method + b" /a " + version + b"\r\n" + fields + b"\r\n" + body


def summary(d):
    return (d.rule, d.body, d.body_length, d.extra_bytes)


def codes(d):
    return [(f.severity, f.code) for f in d.findings]


class Rule1Tests(unittest.TestCase):
    def test_head_response_has_no_body(self):
        d = decide(response(b"Content-Length: 10\r\n"), "response", "HEAD")
        self.assertEqual(summary(d), (1, "none", 0, 0))
        self.assertEqual(codes(d), [("info", "length-field-ignored")])
        self.assertIn("its Content-Length field does not frame it", d.findings[0].message)

    def test_status_codes_without_body(self):
        for status in (b"100 Continue", b"101 Switching Protocols", b"199 X", b"204 No Content", b"304 Not Modified"):
            d = decide(response(b"Transfer-Encoding: chunked\r\nContent-Length: 3\r\n", b"", status), "response")
            self.assertEqual(summary(d), (1, "none", 0, 0), status)
            self.assertEqual(codes(d), [("info", "length-field-ignored"), ("info", "length-field-ignored")])
            self.assertIn("its Transfer-Encoding field", d.findings[0].message)

    def test_extra_bytes_after_bodyless_response(self):
        d = decide(response(b"", b"abc", b"204 No Content"), "response")
        self.assertEqual(summary(d), (1, "none", 0, 3))
        self.assertEqual(codes(d), [("warning", "extra-bytes-after-message")])

    def test_head_is_case_sensitive(self):
        self.assertEqual(decide(response(b"Content-Length: 3\r\n", b"abc"), "response", "head").rule, 6)


class Rule2Tests(unittest.TestCase):
    def test_connect_2xx_is_tunnel(self):
        d = decide(response(b"Content-Length: 3\r\n", b"raw tunnel bytes"), "response", "CONNECT")
        self.assertEqual((summary(d), codes(d)), ((2, "tunnel", None, 0), []))

    def test_connect_non_2xx_is_not_tunnel(self):
        d = decide(response(b"Content-Length: 3\r\n", b"abc", b"407 Proxy"), "response", "CONNECT")
        self.assertEqual(summary(d), (6, "length", 3, 0))


class Rule3And4Tests(unittest.TestCase):
    def test_both_length_fields(self):
        for kind, build in (("request", request), ("response", response)):
            d = decide(build(b"Content-Length: 4\r\nTransfer-Encoding: chunked\r\n", CHUNKED + b"GET"), kind)
            self.assertEqual(summary(d), (4, "chunked", 3, 3), kind)
            self.assertEqual(codes(d), [("error", "smuggling-signal-both-length-fields"),
                                        ("warning", "extra-bytes-after-message")])
            self.assertEqual(d.findings[0].where, "line 3 offset %d" % (37 if kind == "request" else 36))

    def test_chunked_final(self):
        for te in (b"chunked", b"Chunked", b"gzip, chunked", b"gzip,,  CHUNKED ,"):
            d = decide(request(b"Transfer-Encoding: " + te + b"\r\n", CHUNKED), "request")
            self.assertEqual((summary(d), codes(d)), ((4, "chunked", 3, 0), []), te)

    def test_chunked_across_two_lines(self):
        d = decide(response(b"Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n", CHUNKED), "response")
        self.assertEqual(summary(d), (4, "chunked", 3, 0))
        self.assertEqual(codes(d), [("info", "repeated-transfer-encoding")])

    def test_chunked_decode_error_is_invalid(self):
        d = decide(response(b"Transfer-Encoding: chunked\r\n", b"+3\r\nabc\r\n0\r\n\r\n"), "response")
        self.assertEqual(summary(d), (4, "invalid", None, 0))
        self.assertEqual(codes(d), [("error", "bad-chunk-size")])
        self.assertEqual(d.findings[0].where, "offset 47")

    def test_chunked_twice(self):
        d = decide(response(b"Transfer-Encoding: chunked, chunked\r\n", CHUNKED), "response")
        self.assertEqual((summary(d), codes(d)), ((4, "invalid", None, 0), [("error", "chunked-twice")]))

    def test_chunked_twice_not_last(self):
        d = decide(response(b"Transfer-Encoding: chunked, chunked, gzip\r\n", CHUNKED), "response")
        self.assertEqual((summary(d), codes(d)), ((4, "invalid", None, 0), [("error", "chunked-twice")]))

    def test_bad_trailer_makes_body_invalid(self):
        d = decide(response(b"Transfer-Encoding: chunked\r\n", b"0\r\nX : 1\r\n\r\n"), "response")
        self.assertEqual((summary(d), codes(d)), ((4, "invalid", None, 0), [("error", "bad-trailer-line")]))

    def test_not_chunked_final_request(self):
        d = decide(request(b"Transfer-Encoding: chunked, gzip\r\n", CHUNKED), "request")
        self.assertEqual((summary(d), codes(d)), ((4, "invalid", None, 0), [("error", "te-not-chunked-final")]))

    def test_not_chunked_final_response(self):
        d = decide(response(b"Transfer-Encoding: gzip\r\n", CHUNKED), "response")
        self.assertEqual(summary(d), (4, "close-delimited", 13, 0))
        self.assertEqual(codes(d), [("warning", "te-not-chunked-final")])

    def test_bad_transfer_encoding(self):
        for te in (b"", b" , ", b"chunked;q=1", b"gzip, chu nked", b"\"chunked\""):
            d = decide(request(b"Transfer-Encoding: " + te + b"\r\n", CHUNKED), "request")
            self.assertEqual((summary(d), codes(d)), ((4, "invalid", None, 0), [("error", "bad-transfer-encoding")]), te)

    def test_te_in_http10_still_decides(self):
        d = decide(request(b"Transfer-Encoding: chunked\r\n", CHUNKED, version=b"HTTP/1.0"), "request")
        self.assertEqual((summary(d), codes(d)), ((4, "chunked", 3, 0), [("error", "te-in-http10")]))


class Rule5And6Tests(unittest.TestCase):
    def test_bad_content_length_values(self):
        for value, reason in ((b"", "an empty value or list member"), (b"3,", "an empty value or list member"),
                              (b"+3", "\"+3\" is not 1*DIGIT"), (b"0x3", "\"0x3\" is not 1*DIGIT"),
                              (b"3.0", "\"3.0\" is not 1*DIGIT"), (b"-1", "\"-1\" is not 1*DIGIT"),
                              (b"3, 4", "the list members are not all the same"),
                              (b"1" * 19, "a value has more than 18 digits"),
                              (b"\xd9\xa3", "\"\\xd9\\xa3\" is not 1*DIGIT")):
            d = decide(response(b"Content-Length: " + value + b"\r\n", b"abcdef"), "response")
            self.assertEqual((summary(d), codes(d)), ((5, "invalid", None, 0), [("error", "bad-content-length")]), value)
            self.assertIn(reason + "; an invalid Content-Length is an unrecoverable error", d.findings[0].message)

    def test_equal_list_is_accepted(self):
        d = decide(response(b"Content-Length: 3 ,03,\t3\r\n", b"abc"), "response")
        self.assertEqual((summary(d), codes(d)), ((6, "length", 3, 0), [("info", "content-length-list")]))
        self.assertEqual(d.findings[0].message, "a list of 3 equal values is read as 3 (RFC 9112 Section 6.3 rule 5)")

    def test_repeated_lines_are_joined(self):
        d = decide(response(b"Content-Length: 3\r\nContent-Length: 4\r\n", b"abcdef"), "response")
        self.assertEqual(summary(d), (5, "invalid", None, 0))
        self.assertEqual(codes(d), [("warning", "repeated-content-length"), ("error", "bad-content-length")])
        d = decide(response(b"Content-Length: 3\r\nContent-Length: 3\r\n", b"abc"), "response")
        self.assertEqual(summary(d), (6, "length", 3, 0))
        self.assertEqual(codes(d), [("warning", "repeated-content-length"), ("info", "content-length-list")])

    def test_valid_length(self):
        d = decide(request(b"Content-Length: 18\r\n", b"x" * 18), "request")
        self.assertEqual((summary(d), codes(d)), ((6, "length", 18, 0), []))
        d = decide(request(b"Content-Length: 999999999999999999\r\n", b""), "request")
        self.assertEqual(summary(d), (6, "length", 999999999999999999, 0))

    def test_truncated_body(self):
        d = decide(request(b"Content-Length: 10\r\n", b"abc"), "request")
        self.assertEqual((summary(d), codes(d)), ((6, "length", 10, 0), [("error", "truncated-body")]))
        self.assertEqual(d.findings[0].message, "Content-Length is 10 but only 3 body bytes follow; 7 bytes are missing")
        self.assertEqual(d.findings[0].where, "offset 43")

    def test_extra_bytes(self):
        d = decide(response(b"Content-Length: 3\r\n", b"abcdef"), "response")
        self.assertEqual((summary(d), codes(d)), ((6, "length", 3, 3), [("warning", "extra-bytes-after-message")]))
        self.assertEqual(d.findings[0].where, "offset 41")


class Rule7And8Tests(unittest.TestCase):
    def test_request_without_length_fields(self):
        d = decide(request(b"Host: a\r\n"), "request")
        self.assertEqual((summary(d), codes(d)), ((7, "length", 0, 0), []))
        d = decide(request(b"Host: a\r\n", b"GET / HTTP/1.1\r\n\r\n"), "request")
        self.assertEqual((summary(d), codes(d)), ((7, "length", 0, 18), [("warning", "extra-bytes-after-message")]))

    def test_response_without_length_fields(self):
        d = decide(response(b"", b"all of this"), "response")
        self.assertEqual((summary(d), codes(d)), ((8, "close-delimited", 11, 0), []))


class StopTests(unittest.TestCase):
    def test_bad_start_line_or_truncated_head(self):
        for data, code in ((b"HTTP/1.1 OK\r\n\r\n", "bad-start-line"), (b"POST /a HTTP/1.1\r\nHost: a\r\n",
                                                                       "truncated-header-section")):
            d = decide(data, "response" if data.startswith(b"HTTP") else "request")
            self.assertEqual(summary(d), (None, "invalid", None, 0))
            self.assertIn(("error", code), codes(d))


class HelperTests(unittest.TestCase):
    def test_parse_codings(self):
        self.assertEqual(parse_codings(b" GZIP ,\t, chunked"), (["gzip", "chunked"], b""))
        self.assertEqual(parse_codings(b"a, b c"), (["a"], b"b c"))

    def test_parse_length(self):
        self.assertEqual(parse_length(b"0"), (0, 1, ""))
        self.assertEqual(parse_length(b"7, 07"), (7, 2, ""))
        self.assertEqual(parse_length(b"9" * 18)[0], 10 ** 18 - 1)


if __name__ == "__main__":
    unittest.main()
