"""Finding records and small text helpers."""
from typing import Dict, Iterable, List, NamedTuple, Tuple

SEVERITIES = ("error", "warning", "info")
MAX_PER_CODE = 20


class Finding(NamedTuple):
    severity: str
    code: str
    where: str
    message: str


def plural(n: int, word: str) -> str:
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def missing(n: int) -> str:
    return "1 byte is missing" if n == 1 else "%d bytes are missing" % n


def show_bytes(data: bytes) -> str:
    """Printable ASCII stays; a backslash doubles; CR, LF, TAB use letters; others use \\xNN."""
    out = []
    for b in data:
        if b == 0x5C:
            out.append("\\\\")
        elif b == 0x0D:
            out.append("\\r")
        elif b == 0x0A:
            out.append("\\n")
        elif b == 0x09:
            out.append("\\t")
        elif 0x20 <= b <= 0x7E:
            out.append(chr(b))
        else:
            out.append("\\x%02x" % b)
    return "".join(out)


def clip(data: bytes, limit: int = 40) -> str:
    """show_bytes of at most `limit` bytes, with "..." when cut."""
    if len(data) > limit:
        return show_bytes(data[:limit]) + "..."
    return show_bytes(data)


def at_line(line: int, offset: int) -> str:
    return "line %d offset %d" % (line, offset)


def at_offset(offset: int) -> str:
    return "offset %d" % offset


def count(findings: Iterable[Finding], severity: str) -> int:
    return sum(1 for f in findings if f.severity == severity)


def finish(findings: List[Finding]) -> Tuple[Finding, ...]:
    """Keep at most MAX_PER_CODE findings per (severity, code), then order errors, warnings, info."""
    seen: Dict[Tuple[str, str], int] = {}
    kept: List[Finding] = []
    for f in findings:
        key = (f.severity, f.code)
        seen[key] = seen.get(key, 0) + 1
        if seen[key] <= MAX_PER_CODE:
            kept.append(f)
    for (severity, code), n in seen.items():
        if n > MAX_PER_CODE:
            kept.append(Finding("info", "more-findings", code,
                                "%s more %s %s findings are not shown" % (n - MAX_PER_CODE, severity, code)))
    return tuple(sorted(kept, key=lambda f: SEVERITIES.index(f.severity)))
