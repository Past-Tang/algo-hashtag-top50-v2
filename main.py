import _sre
from _collections import _count_elements

try:
    import posix as _sys_os
    _PATH_SEP = "/"
except ImportError:
    import nt as _sys_os
    _PATH_SEP = "\\"

_RD_MODE = _sys_os.O_RDONLY | getattr(_sys_os, "O_BINARY", 0)
_WR_MODE = _sys_os.O_WRONLY | _sys_os.O_CREAT | _sys_os.O_TRUNC | getattr(_sys_os, "O_BINARY", 0)

# Precompiled _sre bytecode for b"#[a-z0-9_]++" (POSSESSIVE_REPEAT_ONE, avoids re/sre_compile import).
_LOW_VM = (
    14, 8, 1, 2, 4294967295, 1, 1, 35, 0,
    16, 35,
    29, 16, 1, 4294967295,
    13, 11,
    9, 0, 67043328, 2147483648, 134217726, 0, 0, 0, 0,
    0, 1, 1,
)
_NON_VM = (
    14, 15, 4, 1, 1, 21, 9, 0, 67043328, 2147483648, 134217726, 0, 0, 0, 0, 0,
    13, 12, 21, 9, 0, 67043328, 2147483648, 134217726, 0, 0, 0, 0, 0, 1,
)
_SCAN_LOW = _sre.compile(b"#[a-z0-9_]++", 256, list(_LOW_VM), 0, {}, (None,)).findall
_IS_LOW_BYTE = bytes(
    1 if (48 <= c <= 57 or 97 <= c <= 122 or c == 95) else 0
    for c in range(256)
)
_CHUNK_BYTES = 32768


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
        ranked = [(-cnt, tag) for tag, cnt in freq.items() if cnt >= thresh]
        ranked.sort()
        return b"\n".join([b"%b %d" % (tag, -neg_c) for neg_c, tag in ranked])

    if asc_counts[-1] > thresh:
        ranked = [(-cnt, tag) for tag, cnt in freq.items() if cnt > thresh]
        ranked.sort()
        out_rows = [b"%b %d" % (tag, -neg_c) for neg_c, tag in ranked]
        rem_slots = 50 - len(out_rows)
    else:
        out_rows = []
        rem_slots = 50

    if asc_counts[0] == thresh and asc_counts[-1] == thresh:
        tie_pool = list(freq)
    else:
        tie_pool = [tag for tag, cnt in freq.items() if cnt == thresh]
    n_ties = len(tie_pool)
    if n_ties > 512 and rem_slots < n_ties:
        stride = n_ties // 256
        samples = sorted(tie_pool[::stride])
        piv_idx = (rem_slots * len(samples) * 3) // n_ties + 2
        if piv_idx < len(samples):
            piv = samples[piv_idx]
            small = [tag for tag in tie_pool if tag <= piv]
            if len(small) >= rem_slots:
                tie_pool = small
    tie_pool.sort()
    tail_fmt = b" %d" % thresh
    out_rows.extend([tag + tail_fmt for tag in tie_pool[:rem_slots]])
    return b"\n".join(out_rows)


def _count_hashtags(blob: bytes) -> tuple[dict[bytes, int], object, object]:
    freq: dict[bytes, int] = {}
    if not blob:
        return freq, None, None

    fh = blob.find(35)
    if fh == -1:
        return freq, None, None

    ce = _count_elements
    scan_low = _SCAN_LOW
    step = _CHUNK_BYTES
    low_buf = blob.lower() if fh < 64 else blob[fh:].lower()
    total_len = len(low_buf)

    if total_len <= step:
        hits = scan_low(low_buf)
        if hits:
            ce(freq, hits)
        return freq, hits, low_buf

    is_low = _IS_LOW_BYTE
    find_hash = low_buf.find
    find_non = None
    hits = None
    pos = 0
    while pos < total_len:
        if total_len - pos <= step:
            end = total_len
        else:
            end = pos + step
            if is_low[low_buf[end]]:
                k = end + 1
                lim = end + 32
                if lim > total_len:
                    lim = total_len
                while k < lim and is_low[low_buf[k]]:
                    k += 1
                if k == lim and k < total_len:
                    if find_non is None:
                        find_non = _sre.compile(
                            b"[^a-z0-9_]", 256, list(_NON_VM), 0, {}, (None,)
                        ).search
                    m = find_non(low_buf, k)
                    end = m.start() if m else total_len
                else:
                    end = k
        hits = scan_low(low_buf, pos, end)
        if hits:
            ce(freq, hits)
        if end >= total_len:
            break
        pos = find_hash(35, end)
        if pos == -1:
            break
    return freq, hits, low_buf


def run_counter() -> None:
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
