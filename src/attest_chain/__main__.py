"""CLI: attest-chain verify --statement S.json --artifact F --format text|json [--fail-on]"""
from __future__ import annotations

import argparse
import json
import sys

from . import Verdict, digest_of, parse_statement, verify


def render_text(v: Verdict) -> str:
    lines = [f"attest-chain: {v.subject} -> {'CONSISTENT' if v.consistent else 'INCONSISTENT'}"]
    for c in v.checks:
        lines.append(f"  [{'ok' if c.ok else 'FAIL'}] {c.name}: {c.detail}")
    for note in v.notes:
        lines.append(f"note: {note}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="attest-chain")
    ap.add_argument("--statement", required=True, help="in-toto statement JSON")
    ap.add_argument("--artifact", required=True, help="artifact bytes to verify")
    ap.add_argument("--source", help="expected source substring")
    ap.add_argument("--builder", help="expected builder substring")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    ap.add_argument("--fail-on", choices=("inconsistent", "none"), default="none")
    args = ap.parse_args(argv)

    try:
        with open(args.statement, encoding="utf-8") as fh:
            statement = parse_statement(fh.read())
        with open(args.artifact, "rb") as fh:
            artifact = fh.read()
    except (OSError, ValueError) as exc:
        print(f"attest-chain: error: {exc}", file=sys.stderr)
        return 2
    verdict = verify(statement, artifact, expected_source=args.source, expected_builder=args.builder)

    if args.format == "json":
        print(json.dumps(verdict.as_dict(), indent=2, ensure_ascii=False))
    else:
        print(render_text(verdict))
    if args.fail_on == "inconsistent" and not verdict.consistent:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
