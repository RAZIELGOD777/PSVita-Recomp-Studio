# Third-party parts
- `tools/vita3k-recomp.patch`: changes to [Vita3K](https://github.com/Vita3K/Vita3K) (GPL-2.0-or-later, copyright the Vita3K team), applied to commit 21bce6ca8eb35af5c57e9799a90a02e6185b82ae by `tools/setup-vita3k.sh`. Vita3K itself is downloaded, not included.
- The Studio downloads [vita-headers](https://github.com/vitasdk/vita-headers) (vitasdk) for system function names and uses your own install of [Ghidra](https://ghidra-sre.org) (Apache-2.0). Neither is included.
- Rust crates fetched by cargo keep their own licences (MIT and/or Apache-2.0)
Everything else: GPL-3.0 (LICENSE).
