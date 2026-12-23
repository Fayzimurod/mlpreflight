"""Container and compression handling (zlib, gzip, bz2, xz, lzma, numpy, zip)."""
import bz2
import io
import lzma
import re
import zipfile
import zlib
from .config import MAX_MEMBER_UNPACKED, MAX_UNPACKED, finding
from .pickle_scan import check_pickle


def unpacker(data):
    """Returns a decompressor for compressed files (e.g. joblib with compress=3), or None."""
    if data[:2] in (b"x\x01", b"x^", b"x\x9c", b"x\xda"):
        return zlib.decompressobj()
    if data[:2] == b"\x1f\x8b":
        return zlib.decompressobj(31)
    if data[:3] == b"BZh":
        return bz2.BZ2Decompressor()
    if data[:6] == b"\xfd7zXZ\x00":
        return lzma.LZMADecompressor()
    if data[:3] == b"\x5d\x00\x00":
        return lzma.LZMADecompressor(lzma.FORMAT_ALONE)
    return None


def check_blob(path, data):
    packed = unpacker(data)
    if packed:
        try:
            plain = packed.decompress(data, MAX_UNPACKED)
        except (OSError, zlib.error, lzma.LZMAError) as e:
            return [finding(path, "UNVERIFIED", f"cannot decompress ({type(e).__name__})")]
        out = check_blob(path, plain)
        if not packed.eof or packed.unused_data:
            out.append(finding(path, "UNVERIFIED", "too large, truncated or has extra compressed data"))
        return out
    if data.startswith(b"\x93NUMPY"):
        start = 10 if data[6:7] == b"\x01" else 12
        size = int.from_bytes(data[8:start], "little")
        header = data[start:start + size]
        has_objects = b"'O'" in header or b"|O" in header
        return check_pickle(path, data[start + size:]) if has_objects else []
    if data.startswith(b"PK"):
        out = []
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist():
                    if info.file_size > MAX_MEMBER_UNPACKED:
                        out.append(
                            finding(f"{path}!{info.filename}", "UNVERIFIED", "archive entry exceeds size limit")
                        )
                        continue
                    if re.search(r"/data/\d+$", info.filename):
                        continue
                    member = z.read(info)
                    if len(member) > MAX_MEMBER_UNPACKED:
                        out.append(
                            finding(f"{path}!{info.filename}", "UNVERIFIED", "archive entry exceeds size limit")
                        )
                        continue
                    if member[:1] == b"\x80" or member[:6] == b"\x93NUMPY" or info.filename.endswith(".pkl"):
                        out += check_blob(f"{path}!{info.filename}", member)
        except Exception as e:
            out.append(finding(path, "UNVERIFIED", f"broken archive ({type(e).__name__})"))
        return out
    return check_pickle(path, data)
