"""Filesystem traversal and finding filtering."""
import os
from .config import MAX_TEXT_BYTES, MODEL_EXT, SKIP_DIRS, TEXT_EXT, finding
from .formats import check_blob
from .text_scan import check_text


def scan(target):
    if not os.path.exists(target):
        raise FileNotFoundError(f"no such path: {target}")
    if os.path.isfile(target):
        paths = [target]
    else:
        paths = []
        for d, dirs, files in os.walk(target):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            paths += [os.path.join(d, f) for f in files]
    out = []
    for path in sorted(paths):
        low, name = path.lower(), os.path.basename(path)
        if os.path.islink(path):
            continue
        if name == ".env":
            out.append(finding(path, "SECRET", ".env file: never commit it"))
        try:
            if low.endswith(MODEL_EXT):
                with open(path, "rb") as f:
                    out += check_blob(path, f.read())
            elif low.endswith(TEXT_EXT) or name == ".env":
                if os.path.getsize(path) > MAX_TEXT_BYTES:
                    out.append(finding(path, "UNVERIFIED", "text file over 20 MB was not scanned"))
                    continue
                with open(path, encoding="utf-8", errors="replace") as f:
                    out += check_text(path, f.read())
        except OSError as e:
            out.append(finding(path, "UNVERIFIED", f"cannot read file ({type(e).__name__})"))
    return out


def accepted(x, allow, trust):
    """Only REVIEW findings can be accepted. DANGER is never hidden."""
    imp = x.get("import", "")
    return x["level"] == "REVIEW" and (imp in allow or any(imp.startswith(p + ".") for p in trust))
