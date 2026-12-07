"""Strict chunked transfer coding decoder (RFC 9112 Section 7.1)."""
from typing import List, NamedTuple, Optional, Tuple

from .findings import Finding, at_offset, clip, missing, plural
from .headers import TCHAR, is_token, value_ok
from .reader import MAX_BYTES

HEXDIG = frozenset(b"0123456789abcdefABCDEF")
WS = frozenset(b" \t")
RULE = "; chunk-size is 1*HEXDIG (RFC 9112 Section 7.1)"


class ChunkResult(NamedTuple):
    findings: Tuple[Finding, ...]
    data_length: Optional[int]
    chunks: int
    extra_bytes: int


def skip_ws(line: bytes, i: int) -> int:
    while i < len(line) and line[i] in WS:
        i += 1
    return i


def quoted_end(line: bytes, i: int) -> int:
    """line[i] is DQUOTE; return the index after the closing DQUOTE, or -1."""
    i += 1
    while i < len(line):
        b = line[i]
        if b == 0x22:
            return i + 1
        if b == 0x5C:
            if i + 1 < len(line) and value_ok(line[i + 1]):
                i += 2
                continue
            return -1
        if not value_ok(b):
            return -1
        i += 1
    return -1


def scan_ext(line: bytes, i: int) -> Tuple[int, int, bool]:
    """Read chunk-ext from index i. Return (extensions, bad index or -1, failed before any ';')."""
    n = len(line)
    exts = 0
    while i < n:
        j = skip_ws(line, i)
        if j >= n:
            return exts, i, exts == 0
        if line[j] != 0x3B:
            return exts, j, exts == 0
        j = skip_ws(line, j + 1)
        k = j
        while k < n and line[k] in TCHAR:
            k += 1
        if k == j:
            return exts, j, False
        j = skip_ws(line, k)
        if j < n and line[j] == 0x3D:
            j = skip_ws(line, j + 1)
            if j < n and line[j] == 0x22:
                end = quoted_end(line, j)
                if end < 0:
                    return exts, j, False
                k = end
            else:
                k = j
                while k < n and line[k] in TCHAR:
                    k += 1
                if k == j:
                    return exts, j, False
        exts += 1
        i = k
    return exts, -1, False


def size_problem(line: bytes, digits: int, bad: int) -> str:
    if digits == 0:
        if not line:
            return "the chunk size is empty"
        b = line[0]
        if b == 0x2B:
            return "a plus sign before the chunk size"
        if b == 0x2D:
            return "a minus sign before the chunk size"
        if b in WS:
            return "whitespace before the chunk size"
        return "byte 0x%02X where the chunk size must start" % b
    if all(b in WS for b in line[bad:]):
        return "whitespace after the chunk size with no extension after it"
    if line[:digits] == b"0" and bad == digits and line[bad] in (0x78, 0x58):
        return "a 0x prefix"
    if line[bad] == 0x5F:
        return "an underscore in the chunk size"
    return "byte 0x%02X after the hex digits" % line[bad]


def decode(data: bytes, base: int = 0) -> ChunkResult:
    findings: List[Finding] = []
    pos = 0
    total = 0
    chunks = 0
    exts = 0
    trailers = 0
    bad_trailers = 0

    def fail(code: str, offset: int, message: str) -> ChunkResult:
        findings.append(Finding("error", code, at_offset(base + offset), message))
        return ChunkResult(tuple(findings), None, chunks, 0)

    while True:
        lf = data.find(b"\n", pos)
        if lf < 0:
            return fail("truncated-chunk", len(data), "the input ends inside a chunk-size line")
        if lf == pos or data[lf - 1] != 0x0D:
            return fail("chunk-line-not-crlf", lf, "a chunk-size line must end in CRLF (RFC 9112 Section 7.1)")
        line = data[pos:lf - 1]
        digits = 0
        while digits < len(line) and line[digits] in HEXDIG:
            digits += 1
        if digits == 0:
            return fail("bad-chunk-size", pos, size_problem(line, 0, 0) + RULE)
        found, bad, in_size = scan_ext(line, digits)
        if bad >= 0:
            if in_size:
                return fail("bad-chunk-size", pos + bad,
                            size_problem(line, digits, bad) + RULE)
            return fail("bad-chunk-ext", pos + bad,
                        "the chunk extension does not match *( BWS \";\" BWS name [ BWS \"=\" BWS value ] ) "
                        "(RFC 9112 Section 7.1.1)")
        exts += found
        significant = line[:digits].lstrip(b"0")
        size = int(significant, 16) if 0 < len(significant) <= 16 else (0 if not significant else None)
        if size is None or size > MAX_BYTES:
            return fail("chunk-larger-than-message", pos,
                        "chunk size 0x%s is larger than the %d-byte limit of this tool; it is read as an exact "
                        "number, with no overflow (RFC 9112 Section 7.1)" % (clip(line[:digits]), MAX_BYTES))
        pos = lf + 1
        if size == 0:
            break
        avail = len(data) - pos
        if size > avail:
            return fail("truncated-chunk", len(data),
                        "the chunk needs %s but only %d remain; %s"
                        % (plural(size, "data byte"), avail, missing(size - avail)))
        pos += size
        total += size
        chunks += 1
        tail = data[pos:pos + 2]
        if tail != b"\r\n":
            if len(tail) < 2 and b"\r\n".startswith(tail):
                return fail("truncated-chunk", len(data),
                            "the input ends before the CRLF after the chunk data; %s"
                            % missing(2 - len(tail)))
            return fail("chunk-data-not-crlf", pos, "chunk data must be followed by CRLF (RFC 9112 Section 7.1)")
        pos += 2
    while True:
        lf = data.find(b"\n", pos)
        if lf < 0:
            return fail("truncated-chunk", len(data), "the input ends inside the trailer section, before the final CRLF")
        if lf == pos or data[lf - 1] != 0x0D:
            return fail("chunk-line-not-crlf", lf, "a trailer line must end in CRLF (RFC 9112 Section 7.1.2)")
        line = data[pos:lf - 1]
        start = pos
        pos = lf + 1
        if not line:
            break
        colon = line.find(b":")
        if colon < 0 or not is_token(line[:colon]) or not all(value_ok(b) for b in line[colon + 1:]):
            findings.append(Finding("error", "bad-trailer-line", at_offset(base + start),
                                    "\"%s\" is not field-name \":\" OWS field-value OWS (RFC 9112 Section 7.1.2)"
                                    % clip(line)))
            bad_trailers += 1
            continue
        trailers += 1
    extra = len(data) - pos
    if exts:
        findings.append(Finding("info", "chunk-ext-ignored", at_offset(base),
                                "%s ignored (RFC 9112 Section 7.1.1)" % plural(exts, "chunk extension")))
    if trailers:
        findings.append(Finding("info", "trailer-fields", at_offset(base),
                                "%s after the last chunk (RFC 9112 Section 7.1.2)" % plural(trailers, "trailer field")))
    if extra:
        findings.append(Finding("warning", "extra-bytes-after-message", at_offset(base + pos),
                                "%s follow the end of the message; they could be a second message or a "
                                "smuggled one" % plural(extra, "byte")))
    return ChunkResult(tuple(findings), None if bad_trailers else total, chunks, extra)
