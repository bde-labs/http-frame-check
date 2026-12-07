"""Decide where the body ends (RFC 9112 Section 6.3, rules 1 to 8)."""
from typing import List, NamedTuple, Optional, Tuple

from . import chunked
from .findings import Finding, at_line, at_offset, clip, missing, plural
from .headers import DIGITS, Head, first, is_token, joined, parse_head

MAX_DIGITS = 18


class Decision(NamedTuple):
    head: Head
    findings: Tuple[Finding, ...]
    rule: Optional[int]
    body: str
    body_length: Optional[int]
    extra_bytes: int


def parse_codings(value: bytes) -> Tuple[List[str], bytes]:
    """Return lowercase codings and the first bad element (b"" when all are tokens)."""
    codings: List[str] = []
    for part in value.split(b","):
        element = part.strip(b" \t")
        if not element:
            continue
        if not is_token(element):
            return codings, element
        codings.append(element.decode("ascii").lower())
    return codings, b""


def parse_length(value: bytes) -> Tuple[Optional[int], int, str]:
    """Return (length or None, number of members, reason when invalid)."""
    members = [m.strip(b" \t") for m in value.split(b",")]
    numbers = set()
    for m in members:
        if not m:
            return None, len(members), "an empty value or list member"
        if not all(b in DIGITS for b in m):
            return None, len(members), "\"%s\" is not 1*DIGIT" % clip(m)
        if len(m) > MAX_DIGITS:
            return None, len(members), "a value has more than %d digits" % MAX_DIGITS
        numbers.add(int(m))
    if len(numbers) > 1:
        return None, len(members), "the list members are not all the same"
    return numbers.pop(), len(members), ""


def body_check(rest: int, length: int, base: int, findings: List[Finding]) -> int:
    if rest < length:
        findings.append(Finding("error", "truncated-body", at_offset(base + rest),
                                "Content-Length is %d but only %d body bytes follow; %s"
                                % (length, rest, missing(length - rest))))
        return 0
    if rest > length:
        findings.append(Finding("warning", "extra-bytes-after-message", at_offset(base + length),
                                "%s follow the end of the message; they could be a second message or a "
                                "smuggled one" % plural(rest - length, "byte")))
    return rest - length


def decide(data: bytes, kind: str, request_method: Optional[str] = None, message_http: bool = False) -> Decision:
    head = parse_head(data, kind, message_http)
    findings = list(head.findings)

    def done(rule: Optional[int], body: str, length: Optional[int], extra: int = 0) -> Decision:
        return Decision(head, tuple(findings), rule, body, length, extra)

    if head.body_offset is None:
        return done(None, "invalid", None)
    base = head.body_offset
    rest = len(data) - base
    te_field = first(head.fields, "transfer-encoding")
    cl_field = first(head.fields, "content-length")
    te = joined(head.fields, "transfer-encoding")
    cl = joined(head.fields, "content-length")
    if kind == "response":
        status = head.status if head.status is not None else 0
        if request_method == "HEAD" or 100 <= status <= 199 or status in (204, 304):
            for f in (te_field, cl_field):
                if f is not None:
                    findings.append(Finding("info", "length-field-ignored", at_line(f.line, f.offset),
                                            "this response has no body (RFC 9112 Section 6.3 rule 1), so its "
                                            "%s field does not frame it" % ("Transfer-Encoding" if f is te_field
                                                                         else "Content-Length")))
            return done(1, "none", 0, body_check(rest, 0, base, findings))
        if request_method == "CONNECT" and 200 <= status <= 299:
            return done(2, "tunnel", None)
    if te is not None and te_field is not None:
        where = at_line(te_field.line, te_field.offset)
        if cl is not None:
            findings.append(Finding("error", "smuggling-signal-both-length-fields", where,
                                    "both Transfer-Encoding and Content-Length; Transfer-Encoding wins, the "
                                    "message ought to be handled as an error, and a proxy MUST remove "
                                    "Content-Length before forwarding (RFC 9112 Section 6.3 rule 3)"))
        codings, bad = parse_codings(te)
        if bad or not codings:
            findings.append(Finding("error", "bad-transfer-encoding", where,
                                    "\"%s\": every Transfer-Encoding list member must be a bare transfer-coding "
                                    "token; this tool reads no parameters (RFC 9112 Section 6.1)" % clip(te)))
            return done(4, "invalid", None)
        if codings.count("chunked") > 1:
            findings.append(Finding("error", "chunked-twice", where,
                                    "chunked is applied more than once (RFC 9112 Section 6.1)"))
            return done(4, "invalid", None)
        if codings[-1] == "chunked":
            result = chunked.decode(data[base:], base)
            findings.extend(result.findings)
            if result.data_length is None:
                return done(4, "invalid", None)
            return done(4, "chunked", result.data_length, result.extra_bytes)
        if kind == "request":
            findings.append(Finding("error", "te-not-chunked-final", where,
                                    "in a request, chunked must be the final transfer coding; a server MUST "
                                    "answer 400 and close the connection (RFC 9112 Section 6.3 rule 4)"))
            return done(4, "invalid", None)
        findings.append(Finding("warning", "te-not-chunked-final", where,
                                "chunked is not the final transfer coding, so the response body is "
                                "close-delimited (RFC 9112 Section 6.3 rule 4)"))
        return done(4, "close-delimited", rest)
    if cl is not None and cl_field is not None:
        where = at_line(cl_field.line, cl_field.offset)
        length, members, reason = parse_length(cl)
        if length is None:
            findings.append(Finding("error", "bad-content-length", where,
                                    "Content-Length \"%s\": %s; an invalid Content-Length is an unrecoverable "
                                    "error (RFC 9112 Section 6.3 rule 5)" % (clip(cl), reason)))
            return done(5, "invalid", None)
        if members > 1:
            findings.append(Finding("info", "content-length-list", where,
                                    "a list of %d equal values is read as %d (RFC 9112 Section 6.3 rule 5)"
                                    % (members, length)))
        return done(6, "length", length, body_check(rest, length, base, findings))
    if kind == "request":
        return done(7, "length", 0, body_check(rest, 0, base, findings))
    return done(8, "close-delimited", rest)
