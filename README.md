# http-frame-check

Find where a saved HTTP/1.1 message really ends, because two programs that disagree about it can hide a second request inside the first.

[![Checks](https://github.com/bde-labs/http-frame-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/http-frame-check/actions/workflows/checks.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

`http-frame-check` reads one saved request or response as bytes.
It applies the eight body-length rules of RFC 9112 Section 6.3 in order and names the rule that decided.
It decodes a chunked body with a strict hand-written parser, and it lists smuggling signals in the header section.
It uses no library HTTP parser for any verdict, and it never opens a network connection.

## Quickstart (30 seconds)

```sh
uvx --from git+https://github.com/bde-labs/http-frame-check http-frame-check decide samples/cl-te-request.txt --kind request --escaped
pipx install git+https://github.com/bde-labs/http-frame-check
python3 -B -m http_frame_check decide samples/cl-te-request.txt --kind request --escaped
```

The sample files use `--escaped` form: `\r`, `\n`, `\t`, `\\` and `\xNN` are escapes, and the file's own line feeds are dropped, so each header can sit on its own line.
Without `--escaped`, the file is read as raw bytes.

## Example

`samples/cl-te-request.txt` is a made-up request with both `Content-Length: 30` and `Transfer-Encoding: chunked`.
A program that trusts `Content-Length` reads 30 body bytes; a program that trusts `Transfer-Encoding` stops after `0\r\n\r\n`, and the rest looks like a second request.

```console
$ python3 -B -m http_frame_check decide samples/cl-te-request.txt --kind request --escaped
error: smuggling-signal-both-length-fields: line 4 offset 63: both Transfer-Encoding and Content-Length; Transfer-Encoding wins, the message ought to be handled as an error, and a proxy MUST remove Content-Length before forwarding (RFC 9112 Section 6.3 rule 3)
warning: extra-bytes-after-message: offset 98: 29 bytes follow the end of the message; they could be a second message or a smuggled one
kind: request
request-method: POST
rule: 6.3 rule 4
body: chunked, 0 data bytes
result: FAIL (1 error, 1 warning, 0 info)
```

Exit codes: `0` no error-level finding, `1` at least one error, `2` usage error or unreadable input.
Add `--json` for one JSON object with the same findings.

## Commands

- `decide FILE --kind request|response [--request-method M] [--message-http] [--escaped] [--json]` decides the body length. `--request-method` names the method of the request that a response answers (`HEAD` and `CONNECT` change the result).
- `chunked FILE [--escaped] [--json]` decodes a chunked body on its own.
- `headers FILE --kind request|response [--message-http] [--escaped] [--json]` checks only the start line and the field lines.

## What it checks

- **Body length (RFC 9112 Section 6.3).** Rule 1: a response to `HEAD`, or a `1xx`, `204` or `304` response, has no body. Rule 2: a `2xx` answer to `CONNECT` is a tunnel. Rule 3: `Transfer-Encoding` and `Content-Length` together give `smuggling-signal-both-length-fields`. Rule 4: chunked as the final coding frames the body; a request whose last coding is not chunked is an error, and such a response is close-delimited. Rule 5: an invalid `Content-Length` is an unrecoverable error, except a list of equal values such as `3, 3`. Rules 6 to 8: a valid length, then length 0 for a request, then close-delimited for a response.
- **`Content-Length` syntax.** Only ASCII digits, at most 18 of them. `+3`, `0x3`, `3.0`, `-1` and an empty value are invalid. Several `Content-Length` lines are joined in order as one list and the tool picks no winner.
- **Chunked body (RFC 9112 Section 7.1).** `chunk-size` is `1*HEXDIG`, so a sign, a `0x` prefix, an underscore and whitespace before or after it are errors. Extensions must match the `chunk-ext` grammar and are then ignored. Every line must end in CRLF. Sizes are exact numbers with no overflow. Bytes after the final CRLF are reported with their count.
- **Header section (RFC 9112 Sections 2.2, 5.1, 5.2, 6.1).** A bare CR, whitespace before a colon, obs-fold, a whitespace-led line before the first field, a line with no colon, a bad field name or value, and `Transfer-Encoding` in an HTTP/1.0 message. A lone LF line end is info, because RFC 9112 allows a recipient to accept it.

## Python 3.12.3 difference table

These rows compare the RFC 9112 reading, this tool, and what Python 3.12.3 `http.client` returned for the same bytes on 2026-12-06.
The Python column is an observation of one library on one version, not a reference result.
Field rows were read by `http.client.parse_headers` and by this tool as the field lines of a `GET / HTTP/1.1` request.
The tests re-check the tool column on every Python version and the Python column only on 3.12.3.

| Input | RFC 9112 reading | http-frame-check | Python 3.12.3 http.client |
|---|---|---|---|
| chunk-size `+3`, `0x3`, ` 3`, `3 `, TAB `3` | `1*HEXDIG` only: invalid | `invalid; bad-chunk-size` | `chunked=True length=None body=b'abc'` |
| chunk-size `-0` | invalid | `invalid; bad-chunk-size` | `chunked=True length=None body=b''` |
| chunk-size `3_0` | invalid | `invalid; bad-chunk-size` | `IncompleteRead` |
| `Transfer-Encoding: chunked` and `Content-Length: 2` | Transfer-Encoding wins; ought to be handled as an error | `chunked 3; smuggling-signal-both-length-fields` | `chunked=True length=None body=b'abc'` |
| `Transfer-Encoding: chunked, gzip` | chunked not final: close-delimited response | `close-delimited 13; no error` | `chunked=False length=None body=b'3\r\nabc\r\n0\r\n\r\n'` |
| `Transfer-Encoding: gzip, chunked` | chunked is final: framed by chunked | `chunked 3; no error` | `chunked=False length=None body=b'3\r\nabc\r\n0\r\n\r\n'` |
| `Content-Length: 3, 3` | equal list: length 3 | `length 3; no error` | `chunked=False length=None body=b'abcdef'` |
| `Content-Length: 3, 4` | unrecoverable error | `invalid; bad-content-length` | `chunked=False length=None body=b'abcdef'` |
| `Content-Length: +3` | `1*DIGIT` only: invalid | `invalid; bad-content-length` | `chunked=False length=3 body=b'abc'` |
| `Content-Length: 0x3`, `3.0`, `-1` | invalid: unrecoverable | `invalid; bad-content-length` | `chunked=False length=None body=b'abcdef'` |
| two `Content-Length` lines, `3` and `4` | joined as the list `3, 4`: unrecoverable | `invalid; bad-content-length` | `chunked=False length=3 body=b'abc'` |
| bare CR: `Host: a` CR `X: 1` | invalid, or replace the CR with SP | `fields host="a X: 1"; bare-cr` | `fields [('Host', 'a'), ('X', '1')]` |
| `Host : a` (space before colon) | a server MUST answer 400 | `fields host="a", x="1"; space-before-colon` | `fields []` |
| `Bad line` with no colon | invalid field line | `fields host="a", x="1"; no-colon` | `fields [('Host', 'a')]` |
| obs-fold: `Host: a` then TAB `b` | reject, or replace the fold with SP | `fields host="a b"; obs-fold` | `fields [('Host', 'a\r\n\tb')]` |
| lone LF line ends | allowed (RFC 9112 Section 2.2 MAY) | `fields host="a", x="1"; no error` | `fields [('Host', 'a'), ('X', '1')]` |

The first row covers five inputs (`+3`, `0x3`, ` 3`, `3 ` and a TAB before `3`); Python read all five as a 3-byte chunk, and the `0x3`, `3.0` and `-1` row covers three `Content-Length` values.

## Scope and non-goals

- One HTTP/1.1 message at a time, request or response, up to 1,048,576 bytes.
- It reports smuggling signals. It does not say that a message is an attack, and it does not test any real proxy or server.
- Not covered: HTTP/2 and HTTP/3 framing, `Upgrade` and WebSocket, TLS, content-coding (it never decompresses gzip), request-target and `Host` rules, connection reuse and pipelining, and transfer-coding parameters.
- It does not judge a real deployment. Two products can both follow RFC 9112 and still differ where the RFC allows a choice.

## Contributing

Report bugs at https://github.com/bde-labs/http-frame-check/issues. Ask questions and share ideas at https://github.com/bde-labs/http-frame-check/discussions.

Issues, new made-up sample messages and pull requests are welcome.
A good report names the input bytes, the RFC 9112 section, and the verdict you expected.
Run `bash check` before you send a change; it needs only Python 3.9 or newer and no network.
