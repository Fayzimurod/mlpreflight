"""Constants, allowlists, and regex patterns for mlpreflight."""
import re

__version__ = "1.0.0"

MODEL_EXT = (".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin", ".joblib", ".npy", ".npz")
TEXT_EXT = (".py", ".ipynb", ".json", ".yaml", ".yml", ".toml", ".txt", ".md", ".sh", ".cfg", ".ini")
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}

MAX_UNPACKED = 500_000_000
MAX_MEMBER_UNPACKED = 500_000_000
MAX_TEXT_BYTES = 20_000_000

SAFE = {
    ("collections", "OrderedDict"),
    ("torch._utils", "_rebuild_tensor_v2"),
    ("torch._utils", "_rebuild_parameter"),
    ("_codecs", "encode"),
    ("numpy", "ndarray"),
    ("numpy", "dtype"),
    ("joblib.numpy_pickle", "NumpyArrayWrapper"),
}
for _core in ("numpy.core", "numpy._core"):
    SAFE |= {(_core + ".multiarray", "_reconstruct"), (_core + ".multiarray", "scalar")}
SAFE |= {
    ("torch", t + "Storage")
    for t in ("Float", "Double", "Half", "BFloat16", "Long", "Int", "Short", "Char", "Byte", "Bool")
}

BAD_MODULES = {
    "os", "posix", "nt", "subprocess", "sys", "socket", "shutil", "runpy", "importlib",
    "pty", "webbrowser", "ctypes", "multiprocessing", "code", "pip",
}
BAD_BUILTINS = {"eval", "exec", "compile", "open", "__import__", "getattr", "input", "breakpoint"}

SECRETS = [(n, re.compile(r)) for n, r in [
    ("Private key", r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
    ("AWS key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{60,})"),
    ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}"),
    ("OpenAI/Anthropic key", r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{32,}"),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}"),
    ("Hardcoded secret", r"""(?i)(?:password|secret|api_?key|token)\w*\s*=\s*\\?["'][^"'\s\\$<{]{12,}\\?["']"""),
]]

RISKY_CODE = [(n, re.compile(r)) for n, r in [
    ("torch.load without weights_only=True runs code stored in the file",
     r"torch\.load\((?![^)\n]*weights_only\s*=\s*True)"),
    ("allow_pickle=True runs code stored in the file", r"allow_pickle\s*=\s*True"),  # preflight:ignore
    ("loading pickle/joblib/dill files runs code stored in the file",
     r"\b(?:pickle|cPickle|dill|cloudpickle|joblib)\.loads?\(|read_pickle\("),
]]


def finding(path, level, message, **extra):
    return {"file": path, "level": level, "message": message, **extra}
