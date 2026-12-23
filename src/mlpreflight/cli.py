"""Command-line interface for mlpreflight."""
import argparse
import csv
import json
import sys
from .config import __version__
from .leak import leak
from .notebook import clean_notebook
from .scanner import accepted, scan


def main(argv=None):
    ap = argparse.ArgumentParser(prog="mlpreflight", description="Safety checks for ML repos")
    ap.add_argument("--version", action="version", version=f"mlpreflight {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan model files, notebooks and code")
    s.add_argument("path", nargs="*", help="files or folders (default: current folder)")
    s.add_argument("--json", action="store_true")
    s.add_argument("--allow", action="append", default=[], metavar="MODULE.NAME",
                   help="accept one REVIEW import you have checked (never hides DANGER)")
    s.add_argument("--trust", action="append", default=[], metavar="PACKAGE",
                   help="accept all REVIEW imports of a package you trust, e.g. sklearn")

    c = sub.add_parser("clean", help="strip notebook outputs (edits files in place)")
    c.add_argument("notebooks", nargs="+")

    l = sub.add_parser("leak", help="find test rows that also appear in train (CSV)")
    l.add_argument("train")
    l.add_argument("test")
    l.add_argument("--ignore", action="append", default=[], help="column to skip, e.g. id")
    l.add_argument("--target", help="label column: also report rows whose label differs")

    args = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    try:
        if args.cmd == "clean":
            for path in args.notebooks:
                clean_notebook(path)
                print("cleaned", path)
            return 0
        if args.cmd == "leak":
            dup, total, conflict = leak(args.train, args.test, args.ignore, args.target)
            print(f"{dup} of {total} test rows also appear in train")
            if args.target:
                print(f"{conflict} of them have a different {args.target} than in train")
            return 1 if dup else 0
        out = []
        for path in args.path or ["."]:
            out += scan(path)
        out = [x for x in out if not accepted(x, set(args.allow), args.trust)]
    except (OSError, ValueError, KeyError, csv.Error) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    problems = [x for x in out if x["level"] != "NOTE"]
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        for x in out:
            print(f"[{x['level']}] {x['file']}: {x['message']}")
        print(f"{len(problems)} finding(s), {len(out) - len(problems)} note(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
