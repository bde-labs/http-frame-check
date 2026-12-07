import ast
import io
import json
import os
import subprocess
import sys
import unittest

from http_frame_check import cli

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "http_frame_check")
ALLOWED_IMPORTS = {"argparse", "contextlib", "json", "sys", "typing"}
FORBIDDEN = ("http.client", "http.server", "http.cookies", "email", "urllib")

CLEAN = """info: chunk-ext-ignored: offset 79: 1 chunk extension ignored (RFC 9112 Section 7.1.1)
info: trailer-fields: offset 79: 1 trailer field after the last chunk (RFC 9112 Section 7.1.2)
kind: response
request-method: (not given)
rule: 6.3 rule 4
body: chunked, 12 data bytes
result: PASS (0 errors, 0 warnings, 2 info)
"""

CL_TE = """error: smuggling-signal-both-length-fields: line 4 offset 63: both Transfer-Encoding and Content-Length; \
Transfer-Encoding wins, the message ought to be handled as an error, and a proxy MUST remove Content-Length before \
forwarding (RFC 9112 Section 6.3 rule 3)
warning: extra-bytes-after-message: offset 98: 29 bytes follow the end of the message; they could be a second \
message or a smuggled one
kind: request
request-method: POST
rule: 6.3 rule 4
body: chunked, 0 data bytes
result: FAIL (1 error, 1 warning, 0 info)
"""

HEX = """error: bad-chunk-size: offset 48: a 0x prefix; chunk-size is 1*HEXDIG (RFC 9112 Section 7.1)
kind: response
request-method: (not given)
rule: 6.3 rule 4
body: invalid
result: FAIL (1 error, 0 warnings, 0 info)
"""

HAZARDS = """error: bare-cr: line 6 offset 101: 1 bare CR byte in the header section; RFC 9112 Section 2.2 says treat \
a bare CR as invalid or replace it with SP, and this tool replaces it with SP
error: space-before-colon: line 3 offset 58: whitespace between the field name and the colon; RFC 9112 Section 5.1 \
says a server MUST answer 400 and a proxy MUST remove it from a response
error: obs-fold: line 5 offset 85: a field line continues on a line that starts with whitespace (RFC 9112 Section \
5.2); this tool joins it to the previous field with one SP
fields: host, transfer-encoding, x-note, x-id
result: FAIL (3 errors, 0 warnings, 0 info)
"""

BODY = """info: chunk-ext-ignored: offset 0: 1 chunk extension ignored (RFC 9112 Section 7.1.1)
info: trailer-fields: offset 0: 1 trailer field after the last chunk (RFC 9112 Section 7.1.2)
body: chunked, 9 data bytes in 2 chunks
result: PASS (0 errors, 0 warnings, 2 info)
"""


def sample(name):
    return os.path.join(ROOT, "samples", name)


def run(argv, opener=open):
    out = io.StringIO()
    err = io.StringIO()
    code = cli.main(argv, stdout=out, stderr=err, opener=opener)
    return code, out.getvalue(), err.getvalue()


def opener_for(data):
    def opener(path, mode):
        return io.BytesIO(data)
    return opener


class SampleTests(unittest.TestCase):
    def test_samples_text_output(self):
        cases = [
            (["decide", sample("clean-chunked-response.txt"), "--kind", "response", "--escaped"], 0, CLEAN),
            (["decide", sample("cl-te-request.txt"), "--kind", "request", "--escaped"], 1, CL_TE),
            (["decide", sample("hex-prefix-chunk-response.txt"), "--kind", "response", "--escaped"], 1, HEX),
            (["headers", sample("header-hazards-request.txt"), "--kind", "request", "--escaped"], 1, HAZARDS),
            (["chunked", sample("chunked-body.txt"), "--escaped"], 0, BODY),
        ]
        for argv, code, text in cases:
            self.assertEqual(run(argv), (code, text, ""), argv[1])

    def test_samples_are_printable_ascii_lf(self):
        for name in sorted(os.listdir(os.path.join(ROOT, "samples"))):
            with open(sample(name), "rb") as handle:
                data = handle.read()
            self.assertTrue(data.endswith(b"\n"), name)
            self.assertTrue(all(b == 0x0A or 0x20 <= b <= 0x7E for b in data), name)


class JsonTests(unittest.TestCase):
    def test_decide_json(self):
        data = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"
        code, out, err = run(["decide", "m.bin", "--kind", "response", "--json"], opener_for(data))
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out), {
            "body": "none", "body_length": 0, "command": "decide", "errors": 0, "extra_bytes": 0,
            "file": "m.bin", "findings": [{"code": "length-field-ignored", "message":
                                           "this response has no body (RFC 9112 Section 6.3 rule 1), so its "
                                           "Content-Length field does not frame it", "severity": "info",
                                           "where": "line 2 offset 25"}],
            "infos": 1, "kind": "response", "request_method": None, "result": "PASS", "rule": 1, "warnings": 0})
        self.assertTrue(out.endswith("}\n"))

    def test_decide_json_invalid(self):
        code, out, err = run(["decide", "m.bin", "--kind", "request", "--json"], opener_for(b"GET /\r\n\r\n"))
        doc = json.loads(out)
        self.assertEqual((code, doc["body"], doc["body_length"], doc["rule"], doc["request_method"], doc["result"]),
                         (1, "invalid", None, None, None, "FAIL"))

    def test_chunked_json(self):
        code, out, err = run(["chunked", "b.bin", "--json"], opener_for(b"1\r\na\r\n0\r\n\r\nzz"))
        doc = json.loads(out)
        self.assertEqual((code, doc["chunks"], doc["data_length"], doc["extra_bytes"], doc["warnings"]), (0, 1, 1, 2, 1))
        code, out, err = run(["chunked", "b.bin", "--json"], opener_for(b"+1\r\na\r\n0\r\n\r\n"))
        doc = json.loads(out)
        self.assertEqual((code, doc["data_length"], doc["errors"]), (1, None, 1))

    def test_headers_json(self):
        code, out, err = run(["headers", "h.bin", "--kind", "response", "--json", "--message-http"],
                             opener_for(b"HTTP/1.1 200 OK\r\nA: 1\r\n b\r\n\r\n"))
        doc = json.loads(out)
        self.assertEqual((code, doc["fields"], doc["infos"], doc["kind"]), (0, ["a"], 1, "response"))


class OptionTests(unittest.TestCase):
    def test_headers_without_fields(self):
        code, out, err = run(["headers", "h.bin", "--kind", "request"], opener_for(b"GET / HTTP/1.1\r\n\r\n"))
        self.assertEqual((code, out), (0, "fields: (none)\nresult: PASS (0 errors, 0 warnings, 0 info)\n"))

    def test_raw_crlf_input(self):
        data = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        code, out, err = run(["decide", "m.bin", "--kind", "response"], opener_for(data))
        self.assertEqual(code, 0)
        self.assertIn("body: length, 2 bytes\n", out)

    def test_request_method_head_and_connect(self):
        data = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"
        code, out, err = run(["decide", "m.bin", "--kind", "response", "--request-method", "HEAD"], opener_for(data))
        self.assertIn("request-method: HEAD\nrule: 6.3 rule 1\nbody: none\n", out)
        code, out, err = run(["decide", "m.bin", "--kind", "response", "--request-method", "CONNECT"], opener_for(data))
        self.assertIn("rule: 6.3 rule 2\nbody: tunnel\n", out)

    def test_close_delimited_text(self):
        code, out, err = run(["decide", "m.bin", "--kind", "response"], opener_for(b"HTTP/1.1 200 OK\r\n\r\nabc"))
        self.assertIn("rule: 6.3 rule 8\nbody: close-delimited, 3 bytes\n", out)

    def test_message_http_makes_obs_fold_info(self):
        data = b"GET / HTTP/1.1\r\nA: 1\r\n b\r\n\r\n"
        self.assertEqual(run(["decide", "m", "--kind", "request"], opener_for(data))[0], 1)
        self.assertEqual(run(["decide", "m", "--kind", "request", "--message-http"], opener_for(data))[0], 0)


class UsageTests(unittest.TestCase):
    def test_usage_errors_exit_2(self):
        for argv in ([], ["decide"], ["decide", "f"], ["decide", "f", "--kind", "both"], ["nope", "f"],
                     ["chunked", "f", "--kind", "request"], ["decide", "f", "--kind", "request", "--es"]):
            code, out, err = run(argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("usage: http-frame-check", err)

    def test_help_exits_0(self):
        code, out, err = run(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("decide", out)

    def test_request_method_rules(self):
        for argv, reason in (
                (["decide", "f", "--kind", "request", "--request-method", "GET"],
                 "--request-method applies only to --kind response"),
                (["decide", "f", "--kind", "response", "--request-method", "GE T"],
                 "--request-method must be a token, such as GET, HEAD or CONNECT"),
                (["decide", "f", "--kind", "response", "--request-method", "\u00c9"],
                 "--request-method must be a token, such as GET, HEAD or CONNECT")):
            self.assertEqual(run(argv, opener_for(b"")), (2, "", "http-frame-check: error: %s\n" % reason))

    def test_input_errors_exit_2_even_with_json(self):
        def failing(path, mode):
            raise OSError("nope")
        self.assertEqual(run(["chunked", "missing.bin", "--json"], failing),
                         (2, "", "http-frame-check: error: cannot read the file \"missing.bin\"\n"))
        self.assertEqual(run(["chunked", "e.txt", "--escaped"], opener_for(b"\\q")),
                         (2, "", "http-frame-check: error: bad escape at offset 0 of the escaped text; "
                                 "use \\r, \\n, \\t, \\\\ or \\xNN\n"))


class ModuleTests(unittest.TestCase):
    def test_module_entry_points(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for module in ("http_frame_check", "http_frame_check.cli"):
            proc = subprocess.run([sys.executable, "-B", "-m", module, "decide", "samples/cl-te-request.txt",
                                   "--kind", "request", "--escaped"], cwd=ROOT, env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
            self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (1, CL_TE, ""), module)

    def test_no_library_http_parser(self):
        for name in sorted(os.listdir(PACKAGE)):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(PACKAGE, name), encoding="utf-8") as handle:
                text = handle.read()
            for word in FORBIDDEN:
                self.assertNotIn(word, text, name)
            for node in ast.walk(ast.parse(text)):
                if isinstance(node, ast.Import):
                    names = {alias.name.split(".")[0] for alias in node.names}
                    self.assertTrue(names <= ALLOWED_IMPORTS, (name, names))
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    self.assertIn(node.module.split(".")[0], ALLOWED_IMPORTS, name)


if __name__ == "__main__":
    unittest.main()
