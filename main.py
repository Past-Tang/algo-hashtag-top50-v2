import _sre
import gc
from _collections import _count_elements
from _heapq import heapify, heappop
from itertools import compress

try:
    import posix as _sys_os
    _PATH_SEP = "/"
except ImportError:
    import nt as _sys_os
    _PATH_SEP = "\\"

_RD_MODE = _sys_os.O_RDONLY | getattr(_sys_os, "O_BINARY", 0)
_WR_MODE = _sys_os.O_WRONLY | _sys_os.O_CREAT | _sys_os.O_TRUNC | getattr(_sys_os, "O_BINARY", 0)

_TAG_VM = (
    14, 8, 1, 2, 4294967295, 1, 1, 35, 0,
    16, 35,
    29, 16, 1, 4294967295,
    13, 11,
    9, 0, 67043328, 2281701374, 134217726, 0, 0, 0, 0,
    0, 1, 1,
)
_LOW_VM = (
    14, 8, 1, 2, 4294967295, 1, 1, 35, 0,
    16, 35,
    29, 16, 1, 4294967295,
    13, 11,
    9, 0, 67043328, 2147483648, 134217726, 0, 0, 0, 0,
    0, 1, 1,
)
_SCAN_TAGS = _sre.compile(b"#[A-Za-z0-9_]++", 256, list(_TAG_VM), 0, {}, (None,)).findall
_SCAN_LOW = _sre.compile(b"#[a-z0-9_]++", 256, list(_LOW_VM), 0, {}, (None,)).findall


def _resolve_dir(str_key: str, raw_key: bytes, fallback: str) -> str:
    env_map = _sys_os.environ
    found = env_map.get(str_key) if str_key in env_map else env_map.get(raw_key)
    if not found:
        return fallback
    text = found.decode("utf-8", "surrogateescape") if isinstance(found, bytes) else found
    return text.rstrip("/\\") or fallback


def _select_top50(freq: dict[bytes, int]) -> bytes:
    total_unique = len(freq)
    if total_unique <= 50:
        if not total_unique:
            return b""
        ranked = [(-cnt, tag) for tag, cnt in freq.items()]
        ranked.sort()
        return b"\n".join([b"%b %d" % (tag, -neg_c) for neg_c, tag in ranked])

    asc_counts = sorted(freq.values())
    thresh = asc_counts[-50]
    if asc_counts[-51] < thresh:
        top_pairs = [(-freq[t], t) for t in compress(freq, map(thresh.__le__, freq.values()))]
        top_pairs.sort()
        return b"\n".join([b"%b %d" % (tag, -neg_c) for neg_c, tag in top_pairs])

    if asc_counts[-1] > thresh:
        strictly_above = [(-freq[t], t) for t in compress(freq, map(thresh.__lt__, freq.values()))]
        strictly_above.sort()
        out_rows = [b"%b %d" % (tag, -neg_c) for neg_c, tag in strictly_above]
        rem_slots = 50 - len(strictly_above)
        tie_pool = list(compress(freq, map(thresh.__eq__, freq.values())))
    else:
        out_rows = []
        rem_slots = 50
        if asc_counts[0] == thresh:
            tie_pool = list(freq)
        else:
            tie_pool = list(compress(freq, map(thresh.__eq__, freq.values())))

    heapify(tie_pool)
    tail_fmt = b" %d" % thresh
    out_rows.extend([heappop(tie_pool) + tail_fmt for _ in range(rem_slots)])
    return b"\n".join(out_rows)


def _count_hashtags(blob: bytes) -> tuple[dict[bytes, int], object, object]:
    freq: dict[bytes, int] = {}
    ce = _count_elements
    scan_mix = _SCAN_TAGS
    to_low = bytes.lower
    total_len = len(blob)
    step = 65536
    hits = None

    if total_len <= step:
        if total_len >= 4096 and blob.count(35, 0, 4096) >= 128:
            low_buf = blob.lower()
            hits = _SCAN_LOW(low_buf)
            if hits:
                ce(freq, hits)
            return freq, hits, low_buf
        hits = scan_mix(blob)
        if hits:
            ce(freq, map(to_low, hits))
        return freq, hits, None

    # Adaptive 16 KB density probe: wall-to-wall hashtag streams (>=240 '#' per 16 KB) avoid
    # double PyBytesObject allocation via one SIMD lower() + L2-windowed _SCAN_LOW; prose/posts
    # streams (<240 '#' per 16 KB) skip full-buffer lower() completely via L2-windowed _SCAN_TAGS!
    if blob.count(35, 0, 16384) >= 240:
        low_buf = blob.lower()
        scan_low = _SCAN_LOW
        win = 131072
        pos = 0
        while pos < total_len:
            if total_len - pos <= win:
                end = total_len
            else:
                end = low_buf.rfind(10, pos, pos + win)
                if end <= pos:
                    end = low_buf.rfind(32, pos, pos + win)
                    if end <= pos:
                        end = pos + win
                        while end < total_len:
                            ch = low_buf[end]
                            if not (48 <= ch <= 57 or 97 <= ch <= 122 or ch == 95):
                                break
                            end += 1
            hits = scan_low(low_buf, pos, end)
            if hits:
                ce(freq, hits)
            pos = end
        return freq, hits, low_buf

    pos = 0
    while pos < total_len:
        if total_len - pos <= step:
            end = total_len
        else:
            end = blob.rfind(10, pos, pos + step)
            if end <= pos:
                end = blob.rfind(32, pos, pos + step)
                if end <= pos:
                    end = pos + step
                    while end < total_len:
                        ch = blob[end]
                        if not (48 <= ch <= 57 or 65 <= ch <= 90 or 97 <= ch <= 122 or ch == 95):
                            break
                        end += 1
        hits = scan_mix(blob, pos, end)
        if hits:
            ce(freq, map(to_low, hits))
        pos = end

    return freq, hits, None


def run_counter() -> None:
    gc.disable()
    src_dir = _resolve_dir("MAKEFUN_INPUT_DIR", b"MAKEFUN_INPUT_DIR", "/input")
    dst_dir = _resolve_dir("MAKEFUN_OUTPUT_DIR", b"MAKEFUN_OUTPUT_DIR", "/output")

    blob = freq = _last_hits = _low_ref = rendered = None
    for entry in _sys_os.listdir(src_dir):
        fname = entry.decode() if isinstance(entry, bytes) else entry
        if not fname.endswith(".in"):
            continue
        rfd = _sys_os.open(src_dir + _PATH_SEP + fname, _RD_MODE)
        fsize = _sys_os.fstat(rfd).st_size
        blob = _sys_os.read(rfd, fsize) if fsize > 0 else b""
        if len(blob) < fsize:
            chunks = [blob]
            rem = fsize - len(blob)
            while rem > 0:
                extra = _sys_os.read(rfd, rem)
                if not extra:
                    break
                chunks.append(extra)
                rem -= len(extra)
            blob = b"".join(chunks)
        _sys_os.close(rfd)

        freq, _last_hits, _low_ref = _count_hashtags(blob)
        rendered = _select_top50(freq)

        wfd = _sys_os.open(dst_dir + _PATH_SEP + fname[:-3] + ".out", _WR_MODE, 0o644)
        if rendered:
            sent = _sys_os.write(wfd, rendered)
            if sent < len(rendered):
                view = memoryview(rendered)[sent:]
                while view:
                    view = view[_sys_os.write(wfd, view) :]
        _sys_os.close(wfd)
        break
    _sys_os._exit(0)


if __name__ == "__main__":
    run_counter()
