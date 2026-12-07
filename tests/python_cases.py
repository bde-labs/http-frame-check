"""The 16 rows of the Python difference table in README.md, as exact bytes.

Each row: (label, kind, inputs, RFC 9112 reading). A "response" row is a whole
response read by http.client.HTTPResponse; a "fields" row is a header block read
by http.client.parse_headers and checked by this tool as the field lines of a
request that starts with "GET / HTTP/1.1".
"""

OK = b"HTTP/1.1 200 OK\r\n"
TE = OK + b"Transfer-Encoding: chunked\r\n\r\n"
BODY = b"\r\nabc\r\n0\r\n\r\n"
REQUEST_LINE = b"GET / HTTP/1.1\r\n"

ROWS = [
    ("chunk-size `+3`, `0x3`, ` 3`, `3 `, TAB `3`", "response",
     [TE + size + BODY for size in (b"+3", b"0x3", b" 3", b"3 ", b"\t3")],
     "`1*HEXDIG` only: invalid"),
    ("chunk-size `-0`", "response", [TE + b"-0" + BODY], "invalid"),
    ("chunk-size `3_0`", "response", [TE + b"3_0" + BODY], "invalid"),
    ("`Transfer-Encoding: chunked` and `Content-Length: 2`", "response",
     [OK + b"Transfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n3" + BODY],
     "Transfer-Encoding wins; ought to be handled as an error"),
    ("`Transfer-Encoding: chunked, gzip`", "response",
     [OK + b"Transfer-Encoding: chunked, gzip\r\n\r\n3" + BODY],
     "chunked not final: close-delimited response"),
    ("`Transfer-Encoding: gzip, chunked`", "response",
     [OK + b"Transfer-Encoding: gzip, chunked\r\n\r\n3" + BODY],
     "chunked is final: framed by chunked"),
    ("`Content-Length: 3, 3`", "response", [OK + b"Content-Length: 3, 3\r\n\r\nabcdef"],
     "equal list: length 3"),
    ("`Content-Length: 3, 4`", "response", [OK + b"Content-Length: 3, 4\r\n\r\nabcdef"],
     "unrecoverable error"),
    ("`Content-Length: +3`", "response", [OK + b"Content-Length: +3\r\n\r\nabcdef"],
     "`1*DIGIT` only: invalid"),
    ("`Content-Length: 0x3`, `3.0`, `-1`", "response",
     [OK + b"Content-Length: " + v + b"\r\n\r\nabcdef" for v in (b"0x3", b"3.0", b"-1")],
     "invalid: unrecoverable"),
    ("two `Content-Length` lines, `3` and `4`", "response",
     [OK + b"Content-Length: 3\r\nContent-Length: 4\r\n\r\nabcdef"],
     "joined as the list `3, 4`: unrecoverable"),
    ("bare CR: `Host: a` CR `X: 1`", "fields", [b"Host: a\rX: 1\r\n\r\n"],
     "invalid, or replace the CR with SP"),
    ("`Host : a` (space before colon)", "fields", [b"Host : a\r\nX: 1\r\n\r\n"],
     "a server MUST answer 400"),
    ("`Bad line` with no colon", "fields", [b"Host: a\r\nBad line\r\nX: 1\r\n\r\n"],
     "invalid field line"),
    ("obs-fold: `Host: a` then TAB `b`", "fields", [b"Host: a\r\n\tb\r\n\r\n"],
     "reject, or replace the fold with SP"),
    ("lone LF line ends", "fields", [b"Host: a\nX: 1\n\n"],
     "allowed (RFC 9112 Section 2.2 MAY)"),
]
