"""Static pickle bytecode analyzer (never executes anything)."""
import io
import pickletools
import re
from .config import BAD_BUILTINS, BAD_MODULES, SAFE, finding

CONSTANTS = {
    "INT", "BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4", "STRING", "BINSTRING",
    "SHORT_BINSTRING", "BINBYTES", "SHORT_BINBYTES", "BINBYTES8", "BYTEARRAY8", "UNICODE",
    "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8", "FLOAT", "BINFLOAT",
}
DTYPE_RX = re.compile(r"[<>=|]?([A-Za-z])(\d+)(?:\[.*\])?")


class G(tuple):
    """A (module, name) global found in a pickle."""


class Dtype:
    def __init__(self, spec):
        self.spec = spec


class Wrapper:
    """Stands for joblib's NumpyArrayWrapper: raw array bytes follow it in the stream."""


def itemsize(spec):
    m = DTYPE_RX.fullmatch(spec) if isinstance(spec, str) else None
    if not m or m.group(1) == "O":
        raise ValueError("unsupported array dtype")
    return int(m.group(2)) * (4 if m.group(1) == "U" else 1)


def skip_array(stream, state):
    """Skips the raw array bytes joblib writes after a NumpyArrayWrapper."""
    shape = state.get("shape") if isinstance(state, dict) else None
    dtype = state.get("dtype") if isinstance(state, dict) else None
    if not (
        isinstance(shape, tuple)
        and all(type(i) is int and i >= 0 for i in shape)
        and isinstance(dtype, Dtype)
    ):
        raise ValueError("unreadable joblib array header")
    count = 1
    for i in shape:
        count *= i
    if state.get("numpy_array_alignment_bytes") is not None:
        pad = stream.read(1)
        if not pad:
            raise ValueError("truncated joblib array")
        stream.seek(pad[0], 1)
    stream.seek(count * itemsize(dtype.spec), 1)


def pop_items(stack, op, mark):
    before = op.stack_before
    if pickletools.markobject in before:
        slice_ = []
        while True:
            x = stack.pop()
            if x is mark:
                break
            slice_.append(x)
        slice_.reverse()
        under = [stack.pop() for _ in range(before.index(pickletools.markobject))][::-1]
        return under + [slice_]
    return [stack.pop() for _ in before][::-1]


def compute_value(name, arg, items, stream):
    if name in CONSTANTS:
        return arg
    if name == "NEWTRUE":
        return True
    if name == "NEWFALSE":
        return False
    if name == "EMPTY_TUPLE":
        return ()
    if name in ("TUPLE1", "TUPLE2", "TUPLE3"):
        return tuple(items)
    if name == "TUPLE":
        return tuple(items[0])
    if name == "EMPTY_DICT":
        return {}
    if name == "DICT":
        s = items[0]
        return {s[i]: s[i + 1] for i in range(0, len(s) - 1, 2) if isinstance(s[i], (str, int, tuple))}
    if name in ("SETITEM", "SETITEMS"):
        target = items[0]
        pairs = [items[1:]] if name == "SETITEM" else [items[1][i:i + 2] for i in range(0, len(items[1]) - 1, 2)]
        if isinstance(target, dict):
            for k, v in pairs:
                if isinstance(k, (str, int, tuple)):
                    target[k] = v
        return target
    if name == "EMPTY_LIST":
        return []
    if name == "LIST":
        return list(items[0])
    if name in ("APPEND", "APPENDS"):
        if isinstance(items[0], list):
            items[0].extend([items[1]] if name == "APPEND" else items[1])
        return items[0]
    if name == "REDUCE":
        call, args = items
        if (
            isinstance(call, G)
            and call[1] == "dtype"
            and str(call[0]).startswith("numpy")
            and isinstance(args, tuple)
            and args
            and isinstance(args[0], str)
        ):
            return Dtype(args[0])
        return None
    if name == "NEWOBJ":
        cls = items[0]
        return Wrapper() if isinstance(cls, G) and tuple(cls) == ("joblib.numpy_pickle", "NumpyArrayWrapper") else None
    if name == "BUILD":
        obj, state = items
        if isinstance(obj, Wrapper):
            skip_array(stream, state)
        return obj
    return None


def pickle_globals(data):
    """Simulates the pickle stack WITHOUT executing anything. Returns (imports, error)."""
    stream, found, first = io.BytesIO(data), [], True
    while first or data[stream.tell():stream.tell() + 1] == b"\x80":
        start, was_first, first = len(found), first, False
        stack, memo, mark = [], {}, object()
        try:
            for op, arg, _ in pickletools.genops(stream):
                name = op.name
                if name in ("PUT", "BINPUT", "LONG_BINPUT"):
                    memo[arg] = stack[-1]
                    continue
                if name == "MEMOIZE":
                    memo[len(memo)] = stack[-1]
                    continue
                if name in ("GET", "BINGET", "LONG_BINGET"):
                    stack.append(memo[arg])
                    continue
                if name == "DUP":
                    stack.append(stack[-1])
                    continue
                items = pop_items(stack, op, mark)
                if name in ("GLOBAL", "INST"):
                    found.append(G(arg.split(" ", 1)))
                    value = found[-1] if name == "GLOBAL" else None
                elif name.startswith("EXT"):
                    found.append(G(("copyreg-extension", str(arg))))
                    value = None
                elif name == "STACK_GLOBAL":
                    ok = all(isinstance(i, str) for i in items)
                    value = G(items) if ok else G(("?", "?"))
                    found.append(value)
                else:
                    value = compute_value(name, arg, items, stream)
                for kind in op.stack_after:
                    stack.append(mark if kind is pickletools.markobject else value)
        except Exception as e:
            if not was_first and len(found) == start:
                break
            return found, type(e).__name__
    return found, None


def check_pickle(path, data):
    imports, error = pickle_globals(data)
    out = []
    for module, name in sorted(set(imports)):
        if (module, name) in SAFE:
            continue
        bad = (
            module.split(".")[0] in BAD_MODULES
            or (module in ("builtins", "__builtin__") and name in BAD_BUILTINS)
        )
        out.append(
            finding(
                path,
                "DANGER" if bad else "REVIEW",
                f"loading this file imports {module}.{name}",
                **{"import": f"{module}.{name}"},
            )
        )
    if error:
        out.append(finding(path, "UNVERIFIED", f"could not fully parse ({error}); do not trust it"))
    return out
