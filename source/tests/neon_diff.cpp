// Differential test: runs each test function's instruction on Dynarmic and as recompiled C, from
// the same random registers, and reports the cases whose results differ.
// usage: neon_diff <eboot.elf> <cases.txt> [trials]
#include <dynarmic/interface/A32/a32.h>
#include <dynarmic/interface/A32/config.h>
#include <dynarmic/interface/exclusive_monitor.h>
#include <sys/mman.h>
#include <xmmintrin.h>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <random>
#include <string>
#include <vector>
extern "C" {
#include "vrt.h"
extern const VFuncEntry vr_table[];
extern const u32 vr_table_count;
}

static std::vector<uint8_t> code;
static uint32_t code_base;
// data window at 0x80000000 (64 KiB): one copy for Dynarmic, one inside the recompiled code's 4 GiB space
constexpr uint32_t DATA = 0x80000000u, DATA_LEN = 0x10000;
static uint8_t dyn_data[DATA_LEN];
static uint8_t *rc_mem;  // guest address 0 for the recompiled code

struct CB : Dynarmic::A32::UserCallbacks {
    uint8_t r8(uint32_t a) { return a - DATA < DATA_LEN ? dyn_data[a - DATA] : a - code_base < code.size() ? code[a - code_base] : 0; }
    void w8(uint32_t a, uint8_t v) { if (a - DATA < DATA_LEN) dyn_data[a - DATA] = v; }
    uint8_t MemoryRead8(uint32_t a) override { return r8(a); }
    uint16_t MemoryRead16(uint32_t a) override { return r8(a) | r8(a + 1) << 8; }
    uint32_t MemoryRead32(uint32_t a) override { return MemoryRead16(a) | (uint32_t)MemoryRead16(a + 2) << 16; }
    uint64_t MemoryRead64(uint32_t a) override { return MemoryRead32(a) | (uint64_t)MemoryRead32(a + 4) << 32; }
    void MemoryWrite8(uint32_t a, uint8_t v) override { w8(a, v); }
    void MemoryWrite16(uint32_t a, uint16_t v) override { w8(a, v); w8(a + 1, v >> 8); }
    void MemoryWrite32(uint32_t a, uint32_t v) override { MemoryWrite16(a, v); MemoryWrite16(a + 2, v >> 16); }
    void MemoryWrite64(uint32_t a, uint64_t v) override { MemoryWrite32(a, v); MemoryWrite32(a + 4, v >> 32); }
    bool MemoryWriteExclusive8(uint32_t a, uint8_t v, uint8_t e) override { if (MemoryRead8(a) != e) return false; MemoryWrite8(a, v); return true; }
    bool MemoryWriteExclusive16(uint32_t a, uint16_t v, uint16_t e) override { if (MemoryRead16(a) != e) return false; MemoryWrite16(a, v); return true; }
    bool MemoryWriteExclusive32(uint32_t a, uint32_t v, uint32_t e) override { if (MemoryRead32(a) != e) return false; MemoryWrite32(a, v); return true; }
    bool MemoryWriteExclusive64(uint32_t a, uint64_t v, uint64_t e) override { if (MemoryRead64(a) != e) return false; MemoryWrite64(a, v); return true; }
    void InterpreterFallback(uint32_t pc, size_t) override { fprintf(stderr, "interpreter fallback at %08x\n", pc); }
    void CallSVC(uint32_t) override {}
    void ExceptionRaised(uint32_t pc, Dynarmic::A32::Exception e) override { fprintf(stderr, "exception %d at %08x\n", (int)e, pc); }
    void AddTicks(uint64_t) override {}
    uint64_t GetTicksRemaining() override { return 1; }
};

static void h_call(VCtx *, u32 t) { fprintf(stderr, "unexpected call %08x\n", t); }
static void h_import(VCtx *, u32) {}
static u32 h_mrc(VCtx *, u32, u32, u32, u32, u32) { return 0; }
static void h_unimpl(VCtx *, u32 a) { fprintf(stderr, "unimpl %08x\n", a); }
static int h_emulate(VCtx *, u32) { return 0; }

static bool load_elf(const char *path) {
    std::ifstream f(path, std::ios::binary);
    std::vector<uint8_t> b((std::istreambuf_iterator<char>(f)), {});
    if (b.size() < 52) return false;
    auto u16 = [&](size_t o) { return (uint32_t)(b[o] | b[o + 1] << 8); };
    auto u32 = [&](size_t o) { return u16(o) | u16(o + 2) << 16; };
    for (uint32_t k = 0; k < u16(44); k++) {
        size_t h = u32(28) + k * u16(42);
        if (u32(h) == 1 && (u32(h + 24) & 1)) {  // PT_LOAD, executable
            code_base = u32(h + 8);
            code.assign(b.begin() + u32(h + 4), b.begin() + u32(h + 4) + u32(h + 16));
            return true;
        }
    }
    return false;
}

static uint32_t rnd_word(std::mt19937 &g) {
    static const uint32_t special[] = {0, 0x80000000u, 0x3F800000u, 0xBF800000u, 0x3F000000u, 0x7F800000u, 0xFF800000u, 0x7FC00000u,
                                       0x7F812345u, 0x00012345u, 0x80000001u, 0x4F000000u, 0x4F800000u, 0xCF000000u, 0x40200000u, 0xC0200000u,
                                       0x3FC00000u, 0x00800000u, 0x7F7FFFFFu, 1, 2, 0xFFFFFFFFu, 0x7FFFFFFFu, 0x80000000u};
    switch (g() % 4) {
    case 0: return special[g() % (sizeof special / sizeof *special)];
    case 1: { float f = std::uniform_real_distribution<float>(-1000, 1000)(g); uint32_t w; memcpy(&w, &f, 4); return w; }
    case 2: return g() % 512 - 256;
    default: return g();
    }
}

int main(int argc, char **argv) {
    setvbuf(stdout, nullptr, _IOLBF, 0);
    if (argc < 3 || !load_elf(argv[1])) { fprintf(stderr, "usage: neon_diff <elf> <cases.txt> [trials]\n"); return 2; }
    std::vector<std::string> names;
    { std::ifstream f(argv[2]); for (std::string l; std::getline(f, l);) names.push_back(l); }
    int trials = argc > 3 ? atoi(argv[3]) : 3000;
    vr_host.call = h_call; vr_host.import = h_import; vr_host.mrc = h_mrc; vr_host.unimpl = h_unimpl; vr_host.emulate = h_emulate;

    rc_mem = (uint8_t *)mmap(nullptr, 1ull << 32, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    mprotect(rc_mem + DATA, DATA_LEN, PROT_READ | PROT_WRITE);
    {   // the code itself (MOVW/MOVT immediates are read from it, as on the Vita)
        const uint32_t lo = code_base & ~0xFFFu, hi = (code_base + code.size() + 0xFFF) & ~0xFFFu;
        mprotect(rc_mem + lo, hi - lo, PROT_READ | PROT_WRITE);
        memcpy(rc_mem + code_base, code.data(), code.size());
    }
    CB cb;
    Dynarmic::A32::UserConfig cfg;
    cfg.callbacks = &cb;
    Dynarmic::ExclusiveMonitor monitor(1);
    cfg.global_monitor = &monitor;
    cfg.processor_id = 0;
    Dynarmic::A32::Jit jit(cfg);
    static VCtx ctx;
    std::mt19937 g(1234);
    int bad_cases = 0, tested = 0;
    // test functions: ARM at 64*i, Thumb at 64*i + 32
    for (size_t i = 0; i < names.size(); i++) {
        for (int th = 0; th < 2; th++) {
            uint32_t addr = code_base + 64 * i + 32 * th;
            const VFuncEntry *e = nullptr;
            for (u32 k = 0; k < vr_table_count; k++) if (vr_table[k].addr == addr) e = &vr_table[k];
            if (!e) { printf("  --   %-28s %s: not recompiled\n", names[i].c_str(), th ? "thumb" : "arm"); continue; }
            tested++;
            int bad = 0, nan_only = 0;
            std::string example;
            for (int t = 0; t < trials; t++) {
                uint32_t init[64];
                for (auto &w : init) w = rnd_word(g);
                for (uint32_t k = 0; k < DATA_LEN; k += 4) { uint32_t x = g(); memcpy(dyn_data + k, &x, 4); }
                memcpy(rc_mem + DATA, dyn_data, DATA_LEN);
                // Dynarmic
                for (int r = 0; r < 13; r++) jit.Regs()[r] = rnd_word(g);
                // r4 is a pointer into the data window, r5 a small offset (memory test cases use them)
                jit.Regs()[4] = DATA + 0x8000 + (g() % 64) * 4;
                jit.Regs()[5] = (g() % 64) - 32;
                jit.Regs()[13] = DATA + 0xC000;
                jit.Regs()[14] = 0x80000000u;
                jit.Regs()[15] = addr;
                jit.SetCpsr(th ? 0x30 : 0x10);
                jit.SetFpscr(0x03000000);  // DN | FZ, as Vita threads start
                memcpy(jit.ExtRegs().data(), init, sizeof init);
                uint32_t core0[13];
                memcpy(core0, jit.Regs().data(), sizeof core0);
                for (int s = 0; s < 8 && jit.Regs()[15] != 0x80000000u; s++) jit.Step();
                // recompiled C
                memset(&ctx, 0, sizeof ctx);
                ctx.mem = rc_mem;
                memcpy(ctx.reg + 768, init, sizeof init);
                for (int r = 0; r < 13; r++) *(uint32_t *)(ctx.reg + 32 + 4 * r) = core0[r];
                *(uint32_t *)(ctx.reg + 88) = 0x80000000u;
                *(uint32_t *)(ctx.reg + 84) = DATA + 0xC000;
                *(uint32_t *)(ctx.reg + 180) = 0x03000000;
                ctx.reg[105] = th;
                unsigned old = _mm_getcsr();
                _mm_setcsr(old | 0x8040);  // FTZ | DAZ like the guest's FZ
                e->fn(&ctx);
                _mm_setcsr(old);
                const uint32_t *got = (const uint32_t *)(ctx.reg + 768);
                const uint32_t *want = jit.ExtRegs().data();
                bool diff = false, real = false;
                // a difference only in NaN encoding (as f32 words or as f64 pairs) counts separately
                auto nan32 = [](uint32_t x) { return (x & 0x7F800000u) == 0x7F800000u && (x & 0x7FFFFF); };
                auto nan64 = [](const uint32_t *p) { uint64_t x = p[0] | (uint64_t)p[1] << 32; return (x & 0x7FF0000000000000ull) == 0x7FF0000000000000ull && (x & 0xFFFFFFFFFFFFFull); };
                for (int w = 0; w < 64; w++) {
                    if (got[w] == want[w]) continue;
                    diff = true;
                    if (!(nan32(got[w]) && nan32(want[w])) && !(nan64(got + (w & ~1)) && nan64(want + (w & ~1)))) real = true;
                }
                if (*(uint32_t *)(ctx.reg + 84) != jit.Regs()[13]) { diff = real = true; if (bad == 0) printf("    sp want %08x got %08x\n", jit.Regs()[13], *(uint32_t *)(ctx.reg + 84)); }
                for (int r = 0; r < 13; r++)
                    if (*(uint32_t *)(ctx.reg + 32 + 4 * r) != jit.Regs()[r]) { diff = real = true; if (bad == 0) printf("    r%d want %08x got %08x\n", r, jit.Regs()[r], *(uint32_t *)(ctx.reg + 32 + 4 * r)); }
                uint32_t nzcv = (uint32_t)ctx.reg[96] << 31 | (uint32_t)ctx.reg[97] << 30 | (uint32_t)ctx.reg[98] << 29 | (uint32_t)ctx.reg[99] << 28;
                if (names[i].find("APSR") != std::string::npos && nzcv != (jit.Cpsr() & 0xF0000000u)) { diff = real = true; if (bad == 0) printf("    nzcv want %x got %x (s4 %08x s8 %08x)\n", jit.Cpsr() >> 28, nzcv >> 28, init[4], init[8]); }
                if (memcmp(rc_mem + DATA, dyn_data, DATA_LEN)) { diff = real = true; if (bad == 0) printf("    memory differs\n"); }
                if (!diff) continue;
                if (!real) { nan_only++; continue; }
                if (bad++ == 0) {
                    char buf[512];
                    buf[0] = 0;
                    int n = 0;
                    for (int w = 0; w < 24; w++)
                        if (got[w] != want[w]) n += snprintf(buf + n, sizeof buf - n, " s%d: in %08x/%08x/%08x want %08x got %08x;", w, init[w], init[(w + 4) & 63], init[(w + 8) & 63], want[w], got[w]);
                    example = buf;
                }
            }
            if (bad) bad_cases++;
            printf("%s %-28s %-5s %5d/%d differ%s%s\n", bad ? "FAIL" : (nan_only ? "nan " : "ok  "), names[i].c_str(), th ? "thumb" : "arm", bad, trials,
                   nan_only ? (" (NaN bits only: " + std::to_string(nan_only) + ")").c_str() : "", example.c_str());
        }
    }
    printf("%d of %d tested functions differ\n", bad_cases, tested);
    return bad_cases != 0;
}
