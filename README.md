# algo-hashtag-top50-v2

[![Bounty](https://make.fun/badge/u-bryanphan-fastest-top-50-hashtag-counter-cdbb025f.svg)](https://make.fun/bounty/u-bryanphan-fastest-top-50-hashtag-counter-cdbb025f)
[![Rank](https://make.fun/badge/u-bryanphan-fastest-top-50-hashtag-counter-cdbb025f/Past-Tang/algo-hashtag-top50-v2/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-top-50-hashtag-counter-cdbb025f)
[![Reward](https://make.fun/badge/u-bryanphan-fastest-top-50-hashtag-counter-cdbb025f/Past-Tang/algo-hashtag-top50-v2/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-top-50-hashtag-counter-cdbb025f)

Exact Top-50 case-insensitive ASCII hashtag counter (`#[a-zA-Z0-9_]+`) in pure Python 3.13 standard library for [Fastest Top-50 Hashtag Counter](https://make.fun/bounty/u-bryanphan-fastest-top-50-hashtag-counter-cdbb025f).

## Architecture & Optimizations

1. **Zero `.py` Stdlib Import Cold-Start**
   - Binds directly to built-in C modules (`gc`, `_sre`, `_collections._count_elements`, `_heapq`, `itertools.compress`, `posix`/`nt`), eliminating `re` and `collections` module compilation overhead on every container start.
2. **Zero-Full-Buffer-Lowercase Direct Mixed-Case `_sre` Bytecode + `64 KB` L2-Cache Windowing**
   - Compiles mixed-case possessive `#[A-Za-z0-9_]++` directly via `_sre.compile`, completely eliminating the multi-megabyte `raw.lower()` buffer allocation and non-hashtag byte lowercasing pass.
   - Scans large texts in zero-copy `64 KB` delimiter-aligned windows (`findall(buf, p, q)`) so matched `PyBytesObject` slices stay hot in L2 cache (`map(bytes.lower, batch)` streamed directly into C `_count_elements`) without splitting arbitrarily long or glued hashtags.
3. **Cutoff-Partitioned Top-50 Selection & Zero-Deallocation `_exit(0)`**
   - Extracts the exact 50th-frequency threshold and uses `itertools.compress` + `_heapq.heapify` tie extraction, keeping buffers alive in-frame across `_os._exit(0)` to skip `Py_FinalizeEx` hash-table teardown.

## License

MIT (`SPDX-License-Identifier: MIT`). See [LICENSE](LICENSE).
