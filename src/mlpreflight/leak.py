"""Train/test CSV leakage detection."""
import csv


def norm(value):
    """Same value after trimming, lower-casing and rounding numbers to 6 digits."""
    value = (value or "").strip().casefold()
    try:
        return format(float(value), ".6g")
    except ValueError:
        return value


def read_table(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        return reader.fieldnames or [], list(reader)


def leak(train, test, ignore=(), target=None):
    """Returns (test rows found in train, test rows total, of those with a different target)."""
    a_cols, a = read_table(train)
    b_cols, b = read_table(test)
    if sorted(a_cols) != sorted(b_cols):
        raise ValueError(f"different columns: {a_cols} vs {b_cols}")
    for column in list(ignore) + ([target] if target else []):
        if column not in a_cols:
            raise ValueError(f"no column {column}")
    features = sorted(c for c in a_cols if c not in ignore and c != target)
    if not features:
        raise ValueError("no columns to compare")
    key = lambda row: tuple(norm(row[c]) for c in features)
    labels = {}
    for row in a:
        labels.setdefault(key(row), set()).add(norm(row[target]) if target else "")
    dup = conflict = 0
    for row in b:
        found = labels.get(key(row))
        if found is not None:
            dup += 1
            conflict += bool(target) and norm(row[target]) not in found
    return dup, len(b), conflict
