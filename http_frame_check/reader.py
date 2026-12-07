"""Read one message from a file, raw or escaped."""
import json
from typing import Callable

MAX_BYTES = 1048576
HEX = b"0123456789abcdefABCDEF"
SIMPLE = {0x72: 0x0D, 0x6E: 0x0A, 0x74: 0x09, 0x5C: 0x5C}


class InputError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def unescape(text: bytes) -> bytes:
    """Escaped form: literal LF is dropped; \\r \\n \\t \\\\ \\xNN; other literal bytes must be 0x20 to 0x7E."""
    out = bytearray()
    i = 0
    n = len(text)
    while i < n:
        b = text[i]
        if b == 0x0A:
            i += 1
        elif b == 0x5C:
            nxt = text[i + 1] if i + 1 < n else -1
            if nxt in SIMPLE:
                out.append(SIMPLE[nxt])
                i += 2
            elif nxt == 0x78 and i + 3 < n and text[i + 2] in HEX and text[i + 3] in HEX:
                out.append(int(text[i + 2:i + 4], 16))
                i += 4
            else:
                raise InputError("bad escape at offset %d of the escaped text; "
                                 "use \\r, \\n, \\t, \\\\ or \\xNN" % i)
        elif 0x20 <= b <= 0x7E:
            out.append(b)
            i += 1
        else:
            raise InputError("byte 0x%02X at offset %d of the escaped text; write it as \\xNN" % (b, i))
    if len(out) > MAX_BYTES:
        raise InputError("the message is longer than %d bytes" % MAX_BYTES)
    return bytes(out)


def read_file(path: str, escaped: bool = False, opener: Callable = open) -> bytes:
    shown = json.dumps(path)
    limit = MAX_BYTES * 4 if escaped else MAX_BYTES
    try:
        with opener(path, "rb") as handle:
            data = handle.read(limit + 1)
    except (OSError, ValueError):
        raise InputError("cannot read the file %s" % shown)
    if len(data) > limit:
        raise InputError("the file %s has more than %d bytes" % (shown, limit))
    return unescape(data) if escaped else bytes(data)
