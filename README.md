# PSVita Recomp Studio (Linux and Windows)

A native app (Rust/egui) that turns a PS Vita game **you own** into native x86-64 code. Ghidra decompiles the game's ARM program, the Studio recompiles it to C and builds it with clang into a library, and a modified Vita3K runs the game with that library instead of emulating the CPU. Test runs find code the analysis missed, and Learn adds it.

**Playing is Linux only** for now: the runtime is a Vita3K build with Linux-specific parts. On Windows the Studio imports and decompiles games and writes their code as C (see *Windows*).

**No games, firmware or keys are included, and nothing here decrypts games.** You need a game you dumped yourself as a decrypted VPK, and the PS Vita firmware installed in Vita3K (see Vita3K's quick-start guide). Please don't share games built with this.

## Needs
- clang, make, git, python3 with yaml (Arch/CachyOS: `sudo pacman -S --needed base-devel clang lld cmake ninja git python-yaml qt6-base qt6-multimedia qt6-svg qt6-tools sdl3 boost openssl`; Ubuntu: `sudo apt install build-essential clang lld cmake ninja-build git python3-yaml libsdl2-dev libgtk-3-dev libssl-dev qt6-base-dev`). Vita3K needs Qt 6.11 or newer.
- [Ghidra](https://ghidra-sre.org) 12 or newer, unpacked into `~/.local/opt` (or set `GHIDRA_HOME`), and a JDK 25+ (what Ghidra 12.2 needs) (`JAVA_HOME`, `~/.local/opt/jdk-*`, or the system's java)
- About 20 minutes once to build Vita3K: `tools/setup-vita3k.sh`

## Install
1. Download `PSVita-Recomp-Studio-Linux.tar.xz` from **Releases** and extract it into a folder without a leading dot in its path (Ghidra refuses hidden folders), or clone this repo and build: `cd source && cargo build --release`, then copy `source/target/release/vita-recomp-studio` to the top folder.
2. Run `tools/setup-vita3k.sh` once. It downloads Vita3K at the tested version, applies `tools/vita3k-recomp.patch` and builds it into `source/vita3k/build/bin`.
3. Start `./vita-recomp-studio`, then use **Import VPK…**, **Decompile (Ghidra)**, **Recompile & build** and **Play**. The first decompile downloads the vitasdk function names (vita-headers).

## Windows

Download `PSVita-Recomp-Studio-Windows.zip` from [Releases](../../releases), unzip it and run `PSVita Recomp Studio.exe`.
You also need [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases) and a [JDK 25 or newer](https://adoptium.net) (tick "Set JAVA_HOME" in its installer). Unpack Ghidra to `C:\` or your Downloads or Documents folder and the studio finds it. Also [Python](https://www.python.org) (tick "Add python.exe to PATH", then run `python -m pip install pyyaml`) and [git](https://git-scm.com).

- **Works on Windows:** importing a VPK, decompiling, and writing the game's code as C (the project's `recomp` folder).
- **Linux only for now:** compiling that code into a playable game, Play, Learn and Export.

The Windows version was tested with Wine, not yet on a real Windows PC. Please report problems under Issues.

## Layout
- `source/recomp`: ARM/Thumb p-code to C recompiler (`vitarecomp`)
- `source/studio`: the app
- `source/runtime/vrt.h`: the header the generated C is built against
- `tools/`: Ghidra scripts, the Vita3K patch and setup, and test helpers (smoke, compare, bisect, ...)

Not affiliated with Sony or the Vita3K team. Licence: GPL-3.0; the Vita3K patch is under Vita3K's GPL-2.0-or-later. See `NOTICES.md`.
