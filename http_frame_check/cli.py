"""Command line: decide, chunked and headers."""
import argparse
import contextlib
import json
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence, TextIO, Tuple

from . import chunked, framing, headers, reader
from .findings import Finding, count, finish, plural

PROG = "http-frame-check"
KINDS = ("request", "response")


class Usage(Exception):
    pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PROG, allow_abbrev=False,
                                     description="Check the framing of one saved HTTP/1.1 message (RFC 9112).")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True
    helps = {"decide": "decide where the body ends (RFC 9112 Section 6.3)",
             "chunked": "decode and check a chunked body only (RFC 9112 Section 7.1)",
             "headers": "check the start line and field lines only (RFC 9112 Sections 2.2, 5)"}
    for name in ("decide", "chunked", "headers"):
        cmd = sub.add_parser(name, allow_abbrev=False, help=helps[name], description=helps[name])
        cmd.add_argument("file", metavar="FILE")
        if name != "chunked":
            cmd.add_argument("--kind", required=True, choices=KINDS)
            cmd.add_argument("--message-http", action="store_true",
                             help="the message is inside a message/http container (obs-fold is info)")
        if name == "decide":
            cmd.add_argument("--request-method", metavar="M",
                             help="the method of the request this response answers")
        cmd.add_argument("--escaped", action="store_true",
                         help="read \\r, \\n, \\t, \\\\ and \\xNN escapes; literal line feeds are dropped")
        cmd.add_argument("--json", action="store_true", help="print one JSON object")
    return parser


def parse(argv: Optional[Sequence[str]], stdout: TextIO, stderr: TextIO) -> Tuple[Optional[argparse.Namespace], int]:
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            return build_parser().parse_args(argv), 0
    except SystemExit as exc:
        return None, 0 if exc.code in (0, None) else 2


def describe(body: str, length: Optional[int]) -> str:
    if body in ("length", "close-delimited"):
        return "%s, %s" % (body, plural(length or 0, "byte"))
    if body == "chunked":
        return "chunked, %s" % plural(length or 0, "data byte")
    return body


def check_usage(args: argparse.Namespace) -> None:
    method = getattr(args, "request_method", None)
    if method is None:
        return
    if args.kind == "request":
        raise Usage("--request-method applies only to --kind response")
    if not headers.is_token(method.encode("ascii", "replace")):
        raise Usage("--request-method must be a token, such as GET, HEAD or CONNECT")


def run(args: argparse.Namespace, data: bytes) -> Tuple[List[Finding], List[str], Dict[str, Any]]:
    if args.command == "chunked":
        result = chunked.decode(data)
        body = "invalid" if result.data_length is None else "chunked, %s in %s" % (
            plural(result.data_length, "data byte"), plural(result.chunks, "chunk"))
        return list(result.findings), ["body: " + body], {
            "chunks": result.chunks, "data_length": result.data_length, "extra_bytes": result.extra_bytes}
    if args.command == "headers":
        head = headers.parse_head(data, args.kind, args.message_http)
        names = [f.name for f in head.fields]
        return list(head.findings), ["fields: " + (", ".join(names) if names else "(none)")], {
            "fields": names, "kind": args.kind}
    method = args.request_method
    decision = framing.decide(data, args.kind, method, args.message_http)
    shown_method = decision.head.method if args.kind == "request" else method
    lines = ["kind: " + args.kind,
             "request-method: " + (shown_method if shown_method is not None else "(not given)"),
             "rule: " + ("none" if decision.rule is None else "6.3 rule %d" % decision.rule),
             "body: " + describe(decision.body, decision.body_length)]
    return list(decision.findings), lines, {
        "body": decision.body, "body_length": decision.body_length, "extra_bytes": decision.extra_bytes,
        "kind": args.kind, "request_method": shown_method, "rule": decision.rule}


def main(argv: Optional[Sequence[str]] = None, stdout: Optional[TextIO] = None,
         stderr: Optional[TextIO] = None, opener: Callable = open) -> int:
    if stdout is None and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    args, code = parse(argv, out, err)
    if args is None:
        return code
    try:
        check_usage(args)
        data = reader.read_file(args.file, args.escaped, opener)
        found, lines, extra = run(args, data)
    except (reader.InputError, Usage) as exc:
        err.write("%s: error: %s\n" % (PROG, exc.reason if isinstance(exc, reader.InputError) else exc))
        return 2
    findings = finish(found)
    errors = count(findings, "error")
    warnings = count(findings, "warning")
    infos = count(findings, "info")
    result = "FAIL" if errors else "PASS"
    if args.json:
        doc: Dict[str, Any] = {"command": args.command, "errors": errors, "file": args.file,
                               "findings": [f._asdict() for f in findings], "infos": infos,
                               "result": result, "warnings": warnings}
        doc.update(extra)
        out.write(json.dumps(doc, sort_keys=True, ensure_ascii=True, indent=2) + "\n")
    else:
        for f in findings:
            out.write("%s: %s: %s: %s\n" % (f.severity, f.code, f.where, f.message))
        for line in lines:
            out.write(line + "\n")
        out.write("result: %s (%s, %s, %d info)\n" % (result, plural(errors, "error"), plural(warnings, "warning"), infos))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
