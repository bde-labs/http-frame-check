"""Split the start line and field lines (RFC 9112 Sections 2.2, 3, 4, 5)."""
from typing import List, NamedTuple, Optional, Tuple

from .findings import Finding, at_line, at_offset, clip, plural

TCHAR = frozenset(b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
DIGITS = frozenset(b"0123456789")
WS = b" \t"


class Field(NamedTuple):
    name: str
    value: bytes
    line: int
    offset: int


class Head(NamedTuple):
    kind: str
    method: Optional[str]
    status: Optional[int]
    minor: Optional[int]
    fields: Tuple[Field, ...]
    findings: Tuple[Finding, ...]
    body_offset: Optional[int]


def is_token(data: bytes) -> bool:
    return len(data) > 0 and all(b in TCHAR for b in data)


def value_ok(b: int) -> bool:
    return b == 0x09 or 0x20 <= b <= 0x7E or b >= 0x80


def joined(fields: Tuple[Field, ...], name: str) -> Optional[bytes]:
    """All field lines with this name, joined in order with ", " (RFC 9110 Section 5.3)."""
    values = [f.value for f in fields if f.name == name]
    return b", ".join(values) if values else None


def first(fields: Tuple[Field, ...], name: str) -> Optional[Field]:
    for f in fields:
        if f.name == name:
            return f
    return None


def parse_version(data: bytes) -> Optional[int]:
    """Return the minor version of HTTP/1.x, else None."""
    if len(data) == 8 and data[:7] == b"HTTP/1." and data[7] in DIGITS:
        return data[7] - 0x30
    return None


def start_line(content: bytes, kind: str) -> Tuple[Optional[str], Optional[int], Optional[int], str]:
    """Return method, status, minor and an error reason ("" when valid)."""
    if kind == "request":
        parts = content.split(b" ")
        if len(parts) != 3 or not all(parts):
            return None, None, None, "a request line is method SP request-target SP HTTP-version (RFC 9112 Section 3)"
        method, target, version = parts
        if not is_token(method):
            return None, None, None, "the method is not a token (RFC 9112 Section 3.1)"
        if not all(0x21 <= b <= 0x7E for b in target):
            return None, None, None, "the request-target has a byte outside 0x21 to 0x7E (RFC 9112 Section 3.2)"
        minor = parse_version(version)
        if minor is None:
            return None, None, None, "the version is not HTTP/1.x; this tool reads HTTP/1.x only (RFC 9112 Section 2.3)"
        return method.decode("ascii"), None, minor, ""
    minor = parse_version(content[:8])
    if minor is None:
        return None, None, None, "the version is not HTTP/1.x; this tool reads HTTP/1.x only (RFC 9112 Section 2.3)"
    code = content[9:12]
    if content[8:9] != b" " or len(code) != 3 or not all(b in DIGITS for b in code) or content[12:13] != b" ":
        return None, None, None, "a status line is HTTP-version SP 3DIGIT SP reason-phrase (RFC 9112 Section 4)"
    if not all(value_ok(b) for b in content[13:]):
        return None, None, None, "the reason-phrase has a control byte (RFC 9112 Section 4)"
    if not 100 <= int(code) <= 599:
        return None, None, None, "the status code is outside 100 to 599 (RFC 9110 Section 15)"
    return None, int(code), minor, ""


def parse_head(data: bytes, kind: str, message_http: bool = False) -> Head:
    findings: List[Finding] = []
    strict = "error" if kind == "request" else "warning"
    lines: List[Tuple[int, int, bytes]] = []
    bare_lf: List[Tuple[int, int]] = []
    bare_cr: List[Tuple[int, int]] = []
    skipped: List[Tuple[int, int]] = []
    pos = 0
    number = 0
    body_offset: Optional[int] = None
    while True:
        lf = data.find(b"\n", pos)
        if lf < 0:
            findings.append(Finding("error", "truncated-header-section", at_offset(len(data)),
                                    "the input ends before the empty line that closes the header section "
                                    "(RFC 9112 Section 2.1)"))
            break
        number += 1
        end = lf - 1 if lf > pos and data[lf - 1] == 0x0D else lf
        if end == lf:
            bare_lf.append((number, lf))
        raw = data[pos:end]
        for i, b in enumerate(raw):
            if b == 0x0D:
                bare_cr.append((number, pos + i))
        content = raw.replace(b"\r", b" ")
        start = pos
        pos = lf + 1
        if not lines and not content and kind == "request":
            skipped.append((number, start))
            continue
        if lines and not content:
            body_offset = pos
            break
        lines.append((number, start, content))
    if skipped:
        findings.append(Finding("info", "leading-empty-line", at_line(*skipped[0]),
                                "%s before the request line; RFC 9112 Section 2.2 says a server SHOULD "
                                "ignore at least one" % plural(len(skipped), "empty line")))
    if bare_lf:
        findings.append(Finding("info", "bare-lf", at_line(*bare_lf[0]),
                                "%s in a bare LF; RFC 9112 Section 2.2 lets a recipient accept it"
                                % plural(len(bare_lf), "line end")))
    if bare_cr:
        findings.append(Finding("error", "bare-cr", at_line(*bare_cr[0]),
                                "%s in the header section; RFC 9112 Section 2.2 says treat a bare CR as "
                                "invalid or replace it with SP, and this tool replaces it with SP"
                                % plural(len(bare_cr), "bare CR byte")))
    method: Optional[str] = None
    status: Optional[int] = None
    minor: Optional[int] = None
    fields: List[Field] = []
    if lines:
        number, start, content = lines[0]
        method, status, minor, reason = start_line(content, kind)
        if reason:
            findings.append(Finding("error", "bad-start-line", at_line(number, start),
                                    "\"%s\": %s" % (clip(content), reason)))
    parts: List[List[bytes]] = []
    prev: Optional[int] = None
    ignored = False
    for number, start, content in lines[1:]:
        if content[:1] in (b" ", b"\t"):
            if ignored:
                findings.append(Finding(strict, "obs-fold", at_line(number, start),
                                        "a line that starts with whitespace continues a line that was ignored, "
                                        "so it is ignored too (RFC 9112 Section 5.2)"))
                continue
            if prev is None:
                findings.append(Finding(strict, "leading-whitespace-line", at_line(number, start),
                                        "a line that starts with whitespace comes before the first field line; "
                                        "RFC 9112 Section 2.2 says reject the message or ignore the line, "
                                        "and this tool ignores it"))
                continue
            findings.append(Finding("info" if message_http else strict, "obs-fold", at_line(number, start),
                                    "a field line continues on a line that starts with whitespace "
                                    "(RFC 9112 Section 5.2); this tool joins it to the previous field with one SP"))
            folded = content.strip(WS)
            check_value(folded, number, start + len(content) - len(content.lstrip(WS)), findings)
            parts[prev].append(folded)
            continue
        colon = content.find(b":")
        if colon < 0:
            findings.append(Finding("error", "no-colon", at_line(number, start),
                                    "\"%s\" has no colon, so it is not a field line; the line is ignored "
                                    "(RFC 9112 Section 5)" % clip(content)))
            ignored = True
            continue
        raw_name = content[:colon]
        name = raw_name.rstrip(WS)
        if len(name) != len(raw_name):
            findings.append(Finding(strict, "space-before-colon", at_line(number, start + len(name)),
                                    "whitespace between the field name and the colon; RFC 9112 Section 5.1 says "
                                    "a server MUST answer 400 and a proxy MUST remove it from a response"))
        if not is_token(name):
            findings.append(Finding("error", "bad-field-name", at_line(number, start),
                                    "\"%s\" is not a token, so it is not a field name; the line is ignored "
                                    "(RFC 9112 Section 5)" % clip(name)))
            ignored = True
            continue
        after = content[colon + 1:]
        value = after.strip(WS)
        check_value(value, number, start + colon + 1 + len(after) - len(after.lstrip(WS)), findings)
        fields.append(Field(name.decode("ascii").lower(), value, number, start))
        parts.append([value])
        prev = len(fields) - 1
        ignored = False
    fields = [f._replace(value=b" ".join(p)) for f, p in zip(fields, parts)]
    lengths = [f for f in fields if f.name == "content-length"]
    if len(lengths) > 1:
        findings.append(Finding("warning", "repeated-content-length", at_line(lengths[1].line, lengths[1].offset),
                                "%s; RFC 9112 Section 6.3 only describes a comma list in one line, so this "
                                "tool joins the lines in order as one list (RFC 9110 Section 5.3) and picks "
                                "no winner" % plural(len(lengths), "Content-Length field line")))
    codings = [f for f in fields if f.name == "transfer-encoding"]
    if len(codings) > 1:
        findings.append(Finding("info", "repeated-transfer-encoding", at_line(codings[1].line, codings[1].offset),
                                "%s are joined in order as one list (RFC 9110 Section 5.3)"
                                % plural(len(codings), "Transfer-Encoding field line")))
    if codings and minor == 0:
        findings.append(Finding("error", "te-in-http10", at_line(codings[0].line, codings[0].offset),
                                "Transfer-Encoding in an HTTP/1.0 message means the framing is faulty "
                                "(RFC 9112 Section 6.1)"))
    return Head(kind, method, status, minor, tuple(fields), tuple(findings),
                body_offset if lines and minor is not None else None)


def check_value(value: bytes, number: int, offset: int, findings: List[Finding]) -> None:
    for i, b in enumerate(value):
        if not value_ok(b):
            findings.append(Finding("error", "bad-field-value", at_line(number, offset + i),
                                    "byte 0x%02X is not allowed in a field value (RFC 9110 Section 5.5)" % b))
            return
