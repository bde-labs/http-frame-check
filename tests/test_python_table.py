"""README.md table: RFC 9112 reading, this tool, and Python 3.12.3 http.client on the same bytes."""
import io
import os
import sys
import unittest

from http_frame_check.findings import show_bytes
from http_frame_check.framing import decide
from tests.python_cases import REQUEST_LINE, ROWS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OBSERVED_ON = (3, 12, 3)


def tool_cell(kind, raw):
    if kind == "fields":
        d = decide(REQUEST_LINE + raw, "request")
        shown = "fields " + ", ".join('%s="%s"' % (f.name, show_bytes(f.value)) for f in d.head.fields)
    else:
        d = decide(raw, "response")
        shown = d.body if d.body_length is None else "%s %d" % (d.body, d.body_length)
    errors = sorted({f.code for f in d.findings if f.severity == "error"})
    return "%s; %s" % (shown, ", ".join(errors) if errors else "no error")


class FakeSocket:
    def __init__(self, data):
        self.file = io.BytesIO(data)

    def makefile(self, *args, **kwargs):
        return self.file


def python_cell(kind, raw):
    import http.client
    if kind == "fields":
        return "fields " + repr(list(http.client.parse_headers(io.BytesIO(raw)).items()))
    resp = http.client.HTTPResponse(FakeSocket(raw))
    resp.begin()
    chunked, length = resp.chunked, resp.length
    try:
        body = resp.read()
    except http.client.IncompleteRead:
        return "IncompleteRead"
    return "chunked=%s length=%s body=%r" % (chunked, length, body)


def readme_rows():
    rows = {}
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("| ") and line.rstrip("\n").endswith(" |"):
                cells = line.rstrip("\n")[2:-2].split(" | ")
                if len(cells) == 4:
                    rows[cells[0]] = cells[1:]
    return rows


class PythonTableTests(unittest.TestCase):
    def test_sixteen_rows_with_rfc_reading(self):
        rows = readme_rows()
        self.assertEqual(len(ROWS), 16)
        for label, kind, inputs, reading in ROWS:
            self.assertIn(label, rows)
            self.assertEqual(rows[label][0], reading, label)

    def test_tool_column_matches_readme(self):
        rows = readme_rows()
        for label, kind, inputs, reading in ROWS:
            for raw in inputs:
                self.assertEqual("`%s`" % tool_cell(kind, raw), rows[label][1], (label, raw))

    def test_python_column_matches_readme(self):
        if sys.version_info[:3] != OBSERVED_ON:
            print("\nnote: the Python column was observed on 3.12.3; this is %d.%d.%d, so it is not re-checked"
                  % sys.version_info[:3])
            self.skipTest("the Python column is an observation of 3.12.3 only")
        rows = readme_rows()
        for label, kind, inputs, reading in ROWS:
            for raw in inputs:
                self.assertEqual("`%s`" % python_cell(kind, raw), rows[label][2], (label, raw))


if __name__ == "__main__":
    unittest.main()
