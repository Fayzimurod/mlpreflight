"""Secret and risky-code scanning for source files and notebooks."""
from .config import RISKY_CODE, SECRETS, finding


def check_text(path, text):
    out, code = [], path.lower().endswith((".py", ".ipynb"))
    for number, line in enumerate(text.splitlines(), 1):
        if "preflight:ignore" in line:
            continue
        out += [finding(f"{path}:{number}", "SECRET", name) for name, rx in SECRETS if rx.search(line)]
        if code:
            out += [finding(f"{path}:{number}", "NOTE", name) for name, rx in RISKY_CODE if rx.search(line)]
    return out
