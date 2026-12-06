// PSVita Recomp Studio: what the recompiled C code needs. The runtime (Vita3K's recomp CPU
// backend) provides the vr_* functions declared extern here.
#pragma once
#include <stdint.h>
#include <string.h>
#include <math.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef unsigned __int128 u128;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;
typedef __int128 s128;
#ifdef __cplusplus
#define VR_ALIGN16 alignas(16)
#else
#define VR_ALIGN16 _Alignas(16)
#endif

// Guest registers at Ghidra's ARM register-space offsets: r0..pc = 32..92, NG ZR CY OV = 96..99,
// Q = 106, GE1..4 = 107..110, cpsr = 112, fpscr = 180, s0/d0/q0 = 768 .. d31 = 1016.
#define VR_REG_BYTES 1088
typedef struct VCtx {
    VR_ALIGN16 u8 reg[VR_REG_BYTES];
    u8 *mem;            // host address of guest address 0
    void *cpu;          // the runtime's CPU object
    u32 excl_addr;      // ldrex reservation
    u32 excl_valid;
    u64 excl_val;
    u32 tpidruro, tpidrurw;
    u32 depth;          // nesting of recompiled calls (for host stack checks)
} VCtx;

typedef struct VFuncEntry {
    u32 addr;
    u32 thumb;
    void (*fn)(VCtx *);
} VFuncEntry;

#define RG(T, off) (*(T *)(c->reg + (off)))
// VR_TRACE builds: one line per instruction, "T pc r0..r12 sp lr pc", to VITA_TRACE_FILE
#ifdef VR_TRACE_ON
#include <stdio.h>
#include <stdlib.h>
static void vr_trace(VCtx *c, u32 pc) {
    static FILE *f;
    if (!f) f = fopen(getenv("VITA_TRACE_FILE") ? getenv("VITA_TRACE_FILE") : "/tmp/vita_trace_rc.txt", "w");
    fprintf(f, "T %08x", pc);
    for (int i = 0; i < 15; i++) fprintf(f, " %08x", RG(u32, 32 + 4 * i));
    fprintf(f, " %08x\n", pc);
}
#else
#define vr_trace(c, pc) ((void)0)
#endif
// unique temporaries that overlap share a byte buffer
#define UBR(T, b, o, n) ({ T v_ = 0; memcpy(&v_, (b) + (o), (n)); v_; })
#define UBW(T, b, o, n, v) do { T v_ = (v); memcpy((b) + (o), &v_, (n)); } while (0)
// Register file accessed with a computed offset (Ghidra's register space)
#define RGX(T, off, n) ({ T v_ = 0; u32 o_ = (u32)(off); if (o_ + (n) <= VR_REG_BYTES) memcpy(&v_, c->reg + o_, (n)); v_; })
#define RGX_ST(T, off, v) do { T v_ = (v); u32 o_ = (u32)(off); if (o_ + sizeof(T) <= VR_REG_BYTES) memcpy(c->reg + o_, &v_, sizeof(T)); } while (0)
#define LD(T, a) ({ T v_; memcpy(&v_, c->mem + (u32)(a), sizeof(T)); v_; })
#define ST(T, a, v) do { T v_ = (T)(v); memcpy(c->mem + (u32)(a), &v_, sizeof(T)); } while (0)
// The 16-bit immediate of the MOVW/MOVT at addr, from the code in guest memory
static inline u32 vr_imm16(VCtx *c, u32 addr, int thumb) {
    if (thumb) {
        u32 h1 = LD(u16, addr), h2 = LD(u16, addr + 2);
        return ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF);
    }
    u32 w = LD(u32, addr);
    return ((w >> 4) & 0xF000) | (w & 0xFFF);
}
#define LDM(T, a) LD(T, a)
#define STM(T, a, v) ST(T, a, v)
static inline u64 LDB(const u8 *p, int n) { u64 v = 0; memcpy(&v, p, n); return v; }
static inline void STB_(u8 *p, u64 v, int n) { memcpy(p, &v, n); }
#define STB(p, v, n) STB_((p), (u64)(v), (n))

static inline float F32(u32 x) { float f; memcpy(&f, &x, 4); return f; }
static inline double F64(u64 x) { double f; memcpy(&f, &x, 8); return f; }
static inline u32 U32F(float f) { u32 x; memcpy(&x, &f, 4); return x; }
/* half-precision (IEEE), as VCVTB/VCVTT: round to nearest, ties to even */
static inline float vr_h2f(u16 h) {
    u32 s = (u32)(h & 0x8000u) << 16, e = (h >> 10) & 31, m = h & 0x3FFu;
    if (e == 31) return F32(m ? 0x7FC00000u : (s | 0x7F800000u));
    if (e) return F32(s | ((e + 112) << 23) | (m << 13));
    float f = (float)m * (1.0f / 16777216.0f);
    return s ? -f : f;
}
static inline u16 vr_f2h(double d) {
    u64 x; memcpy(&x, &d, 8);
    u16 s = (u16)((x >> 48) & 0x8000u);
    if (d != d) return 0x7E00u; /* default NaN */
    double a = d < 0 ? -d : d;
    if (a >= 65520.0) return (u16)(s | 0x7C00u);
    if (a < 1.0 / 16384.0) { /* subnormal: units of 2^-24 */
        double q = a * 16777216.0; u32 n = (u32)q; double r = q - n;
        if (r > 0.5 || (r == 0.5 && (n & 1))) n++;
        return (u16)(s | n);
    }
    u64 ax; memcpy(&ax, &a, 8);
    u32 e = (u32)(ax >> 52) - 1023 + 15; u64 m = ax & 0xFFFFFFFFFFFFFull;
    u32 n = (e << 10) | (u32)(m >> 42); u64 r = m & 0x3FFFFFFFFFFull;
    if (r > 0x20000000000ull || (r == 0x20000000000ull && (n & 1))) n++;
    return (u16)(s | n);
}
static inline u64 U64F(double f) { u64 x; memcpy(&x, &f, 8); return x; }

static inline u8 vr_scarry(u64 a, u64 b, int bits) {
    u64 r = a + b, m = 1ULL << (bits - 1);
    return (((a ^ r) & (b ^ r)) & m) != 0;
}
static inline u8 vr_sborrow(u64 a, u64 b, int bits) {
    u64 r = a - b, m = 1ULL << (bits - 1);
    return (((a ^ b) & (a ^ r)) & m) != 0;
}
// ARM: division by zero gives 0, INT_MIN / -1 gives INT_MIN
static inline s32 vr_sdiv32(s32 a, s32 b) { return b == 0 ? 0 : (a == INT32_MIN && b == -1) ? a : a / b; }
static inline s64 vr_sdiv64(s64 a, s64 b) { return b == 0 ? 0 : (a == INT64_MIN && b == -1) ? a : a / b; }
static inline s32 vr_srem32(s32 a, s32 b) { return b == 0 ? 0 : (b == -1) ? 0 : a % b; }
static inline s64 vr_srem64(s64 a, s64 b) { return b == 0 ? 0 : (b == -1) ? 0 : a % b; }
// ARM VCVT to integer: round toward zero, saturate, NaN -> 0
static inline s32 vr_ftrunc_s32(double d) {
    if (d != d) return 0;
    if (d >= 2147483647.0) return INT32_MAX;
    if (d <= -2147483648.0) return INT32_MIN;
    return (s32)d;
}
// VCVTR: float -> s32 in the FPSCR rounding mode (round to nearest even on the Vita)
static inline s32 vr_fround_s32(double d) {
    if (d != d) return 0;
    d = nearbyint(d);
    if (d >= 2147483647.0) return INT32_MAX;
    if (d <= -2147483648.0) return INT32_MIN;
    return (s32)d;
}
static inline s64 vr_ftrunc_s64(double d) {
    if (d != d) return 0;
    if (d >= 9223372036854775807.0) return INT64_MAX;
    if (d <= -9223372036854775808.0) return INT64_MIN;
    return (s64)d;
}
static inline u32 vr_popcount(u128 x) { return __builtin_popcountll((u64)x) + __builtin_popcountll((u64)(x >> 64)); }
static inline u32 vr_lzcount(u64 x, int bits) {
    if (bits < 64) x &= (1ULL << bits) - 1;
    return x == 0 ? bits : __builtin_clzll(x) - (64 - bits);
}

// Provided by the runtime: it fills vr_host (defined in the game's table.c) after loading the game
typedef struct VHost {
    void (*call)(VCtx *c, u32 target);          // call guest code at target (bit 0 = Thumb)
    void (*import)(VCtx *c, u32 stub_addr);     // an import stub: runs the system function
    u32 (*mrc)(VCtx *c, u32 cp, u32 opc1, u32 opc2, u32 crn, u32 crm);
    void (*unimpl)(VCtx *c, u32 addr);
    // Functions the host chooses (VITA_RECOMP_OFF ranges, inside [off_lo, off_lo + off_len)) run on
    // the CPU emulator instead, for bisecting bugs: emulate() returns 1 when it ran the function there
    int (*emulate)(VCtx *c, u32 target);
    u32 off_lo, off_len;
} VHost;
#define VR_ENTRY(a, t) do { if (__builtin_expect((u32)(a) - vr_host.off_lo < vr_host.off_len, 0)) { if (vr_host.emulate(c, (a) | (t))) return; } } while (0)
extern VHost vr_host;
#define vr_call(c, t) vr_host.call((c), (t))
#define vr_import(c, a) vr_host.import((c), (a))
#define vr_mrc(c, cp, o1, o2, n, m) vr_host.mrc((c), (cp), (o1), (o2), (n), (m))
#define vr_unimpl(c, a) vr_host.unimpl((c), (a))
static inline void vr_excl_mark(VCtx *c, u32 a) { c->excl_addr = a; c->excl_valid = 1; c->excl_val = 0; }
static inline void vr_excl_val(VCtx *c, int k, u64 v) { if (k == 0) c->excl_val = v; else c->excl_val |= v << 32; }
static inline void vr_excl_clear(VCtx *c) { c->excl_valid = 0; }
// strex: store only if the reservation holds and memory still has the value ldrex saw
static inline u8 vr_strex(VCtx *c, u32 a, u64 v, int size) {
    if (!c->excl_valid || c->excl_addr != a) { c->excl_valid = 0; return 0; }
    c->excl_valid = 0;
    u8 *p = c->mem + a;
    switch (size) {
    case 1: { u8 e = (u8)c->excl_val; return __atomic_compare_exchange_n(p, &e, (u8)v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); }
    case 2: { u16 e = (u16)c->excl_val; return __atomic_compare_exchange_n((u16 *)p, &e, (u16)v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); }
    case 4: { u32 e = (u32)c->excl_val; return __atomic_compare_exchange_n((u32 *)p, &e, (u32)v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); }
    default: { u64 e = c->excl_val; return __atomic_compare_exchange_n((u64 *)p, &e, v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); }
    }
}

// ---- NEON (ARMv7 Advanced SIMD). Lanes of a D (8 bytes) or Q (16 bytes) register value.
typedef union { u128 q; float f[4]; u32 w[4]; s32 sw[4]; u16 h[8]; s16 sh[8]; u8 b[16]; s8 sb[16]; u64 d[2]; s64 sd[2]; } V128;
static inline V128 VV(u128 x) { V128 v; v.q = x; return v; }
// NEON always runs flush-to-zero with default NaN (and Vita threads set FZ | DN for VFP too)
static inline float vr_ftz(float x) { return (U32F(x) & 0x7F800000u) == 0 ? F32(U32F(x) & 0x80000000u) : x; }
static inline float vr_dn(float x) { return x != x ? F32(0x7FC00000u) : x; }
static inline u128 vr_bcast32(u32 x) { V128 v; v.w[0] = v.w[1] = v.w[2] = v.w[3] = x; return v.q; }
#define VF_BIN(name, expr) \
    static inline u128 name(u128 a_, u128 b_, int n) { V128 a = VV(a_), b = VV(b_), r = VV(0); for (int i = 0; i < n; i++) { float x = vr_ftz(a.f[i]), y = vr_ftz(b.f[i]); r.f[i] = vr_dn(vr_ftz(expr)); } return r.q; }
VF_BIN(vf_add, x + y)
VF_BIN(vf_sub, x - y)
VF_BIN(vf_mul, x * y)
VF_BIN(vf_absdiff, fabsf(x - y))
// VMIN/VMAX: a NaN gives the default NaN
VF_BIN(vf_min, (x != x || y != y) ? F32(0x7FC00000) : (x == 0 && y == 0) ? (signbit(x) ? x : y) : (x < y ? x : y))
VF_BIN(vf_max, (x != x || y != y) ? F32(0x7FC00000) : (x == 0 && y == 0) ? (signbit(x) ? y : x) : (x > y ? x : y))
#define VC_BIN(name, cond) \
    static inline u128 name(u128 a_, u128 b_, int n) { V128 a = VV(a_), b = VV(b_), r = VV(0); for (int i = 0; i < n; i++) { float x = vr_ftz(a.f[i]), y = vr_ftz(b.f[i]); r.w[i] = (cond) ? 0xFFFFFFFFu : 0; } return r.q; }
VC_BIN(vf_cgt, x > y)
VC_BIN(vf_cge, x >= y)
VC_BIN(vf_ceq, x == y)
static inline u128 vf_mla(u128 d_, u128 a_, u128 b_, int n, int sub) {
    V128 d = VV(d_), a = VV(a_), b = VV(b_);
    for (int i = 0; i < n; i++) { float p = vr_ftz(vr_ftz(a.f[i]) * vr_ftz(b.f[i])), x = vr_ftz(d.f[i]); d.f[i] = vr_dn(vr_ftz(sub ? x - p : x + p)); }
    return d.q;
}
static inline u128 vf_neg(u128 a_, int n) { V128 a = VV(a_); for (int i = 0; i < n; i++) a.w[i] ^= 0x80000000u; return a.q; }
static inline u128 vf_abs(u128 a_, int n) { V128 a = VV(a_); for (int i = 0; i < n; i++) a.w[i] &= 0x7FFFFFFFu; return a.q; }
static inline u128 vi_neg(u128 a_, int bytes, int size) {
    V128 a = VV(a_);
    for (int i = 0; i < size / bytes; i++) {
        if (bytes == 1) a.sb[i] = (s8)(0 - (u8)a.sb[i]);
        else if (bytes == 2) a.sh[i] = (s16)(0 - (u16)a.sh[i]);
        else a.sw[i] = (s32)(0 - (u32)a.sw[i]);
    }
    return a.q;
}
// VPADD/VPMIN/VPMAX (D registers): pairs of n, then pairs of m
static inline u128 vf_padd(u128 n_, u128 m_, int op) {
    V128 n = VV(n_), m = VV(m_), r = VV(0);
    float a0 = vr_ftz(n.f[0]), a1 = vr_ftz(n.f[1]), b0 = vr_ftz(m.f[0]), b1 = vr_ftz(m.f[1]);
    if (op == 0) { r.f[0] = vr_dn(vr_ftz(a0 + a1)); r.f[1] = vr_dn(vr_ftz(b0 + b1)); }
    else { V128 x = VV(0), y = VV(0); x.f[0] = a0; y.f[0] = a1; x.f[1] = b0; y.f[1] = b1; r.q = (op == 1 ? vf_min : vf_max)(x.q, y.q, 2); }
    return r.q;
}
static inline u128 vr_get_element(u128 v_, u32 index, u32 bytes) {
    V128 v = VV(v_);
    if (bytes == 1) return v.b[index & 15];
    if (bytes == 2) return v.h[index & 7];
    if (bytes == 8) return v.d[index & 1];
    return v.w[index & 3];
}
// VMOVL: widen each lane of a D register
static inline u128 vr_copy_long(u128 d_, int bytes, int is_unsigned) {
    V128 d = VV(d_), r = VV(0);
    for (int i = 0; i < 8 / bytes; i++) {
        if (bytes == 1) r.h[i] = is_unsigned ? (u16)d.b[i] : (u16)(s16)d.sb[i];
        else if (bytes == 2) r.w[i] = is_unsigned ? (u32)d.h[i] : (u32)(s32)d.sh[i];
        else r.d[i] = is_unsigned ? (u64)d.w[i] : (u64)(s64)d.sw[i];
    }
    return r.q;
}
// VMUL.I (same size) and VMULL (widening, D x D -> Q)
static inline u128 vi_mul(u128 a_, u128 b_, int bytes, int size) {
    V128 a = VV(a_), b = VV(b_), r = VV(0);
    for (int i = 0; i < size / bytes; i++) {
        if (bytes == 1) r.b[i] = (u8)(a.b[i] * b.b[i]);
        else if (bytes == 2) r.h[i] = (u16)(a.h[i] * b.h[i]);
        else r.w[i] = a.w[i] * b.w[i];
    }
    return r.q;
}
static inline u128 vi_mla(u128 d_, u128 a_, u128 b_, int bytes, int size, int sub) {
    V128 p = VV(vi_mul(a_, b_, bytes, size)), d = VV(d_);
    for (int i = 0; i < size / bytes; i++) {
        if (bytes == 1) d.b[i] = (u8)(sub ? d.b[i] - p.b[i] : d.b[i] + p.b[i]);
        else if (bytes == 2) d.h[i] = (u16)(sub ? d.h[i] - p.h[i] : d.h[i] + p.h[i]);
        else d.w[i] = sub ? d.w[i] - p.w[i] : d.w[i] + p.w[i];
    }
    return d.q;
}
static inline u128 vi_mull(u128 a_, u128 b_, int bytes, int is_unsigned);
static inline u128 vi_mlal(u128 d_, u128 a_, u128 b_, int bytes, int is_unsigned, int sub) {
    V128 p = VV(vi_mull(a_, b_, bytes, is_unsigned)), d = VV(d_);
    for (int i = 0; i < 8 / bytes; i++) {
        if (bytes == 1) d.h[i] = (u16)(sub ? d.h[i] - p.h[i] : d.h[i] + p.h[i]);
        else if (bytes == 2) d.w[i] = sub ? d.w[i] - p.w[i] : d.w[i] + p.w[i];
        else d.d[i] = sub ? d.d[i] - p.d[i] : d.d[i] + p.d[i];
    }
    return d.q;
}
static inline u128 vi_mull(u128 a_, u128 b_, int bytes, int is_unsigned) {
    V128 a = VV(a_), b = VV(b_), r = VV(0);
    for (int i = 0; i < 8 / bytes; i++) {
        if (bytes == 1) r.h[i] = is_unsigned ? (u16)(a.b[i] * b.b[i]) : (u16)(a.sb[i] * b.sb[i]);
        else if (bytes == 2) r.w[i] = is_unsigned ? (u32)a.h[i] * b.h[i] : (u32)((s32)a.sh[i] * b.sh[i]);
        else r.d[i] = is_unsigned ? (u64)a.w[i] * b.w[i] : (u64)((s64)a.sw[i] * b.sw[i]);
    }
    return r.q;
}
// Conversions (VCVT): int -> float uses the FPSCR rounding (round to nearest here)
static inline u64 vr_i2f(u64 x, int in_bytes, int is_unsigned, int out_bytes) {
    double d;
    if (in_bytes == 2) d = is_unsigned ? (double)(u16)x : (double)(s16)x;
    else d = is_unsigned ? (double)(u32)x : (double)(s32)x;
    return out_bytes == 4 ? U32F((float)d) : U64F(d);
}
// float -> int, saturating, NaN -> 0. mode 3 (plain VCVT) rounds toward zero; VCVTR uses the
// FPSCR mode, round to nearest even on the Vita
static inline u32 vr_f2i(u64 x, int in_bytes, int is_unsigned, int mode) {
    double d = in_bytes == 4 ? (double)F32((u32)x) : F64(x);
    if (d != d) return 0;
    d = (mode & 3) == 3 ? trunc(d) : nearbyint(d);
    if (is_unsigned) return d <= 0 ? 0 : d >= 4294967295.0 ? 0xFFFFFFFFu : (u32)d;
    return (u32)(d >= 2147483647.0 ? INT32_MAX : d <= -2147483648.0 ? INT32_MIN : (s32)d);
}
// ARM's reciprocal / reciprocal square root estimates (ARMv7 ARM, FPRecipEstimate/FPRSqrtEstimate)
static inline double vr_recip_est_d(double a) { int q = (int)(a * 512.0); double r = 1.0 / (((double)q + 0.5) / 512.0); int s = (int)(256.0 * r + 0.5); return (double)s / 256.0; }
static inline double vr_rsqrt_est_d(double a) {
    double r;
    if (a < 0.5) { int q0 = (int)(a * 512.0); r = 1.0 / sqrt(((double)q0 + 0.5) / 512.0); }
    else { int q1 = (int)(a * 256.0); r = 1.0 / sqrt(((double)q1 + 0.5) / 256.0); }
    int s = (int)(256.0 * r + 0.5);
    return (double)s / 256.0;
}
static inline u32 vr_recpe32(u32 b) {
    u32 sign = b & 0x80000000u, exp = (b >> 23) & 0xFF, frac = b & 0x7FFFFF;
    if (exp == 0xFF) return frac ? 0x7FC00000u : sign;
    if (exp == 0) return sign | 0x7F800000u;  // zero or flushed denormal
    if (exp >= 253) return sign;               // result would be denormal: flushed to zero
    double scaled = F64((0x3FEull << 52) | ((u64)frac << 29));
    u64 e = U64F(vr_recip_est_d(scaled));
    return sign | ((253 - exp) << 23) | (u32)((e >> 29) & 0x7FFFFF);
}
static inline u32 vr_rsqrte32(u32 b) {
    u32 exp = (b >> 23) & 0xFF, frac = b & 0x7FFFFF;
    if (exp == 0xFF && frac) return 0x7FC00000u;
    if (exp == 0) return (b & 0x80000000u) | 0x7F800000u;
    if (b & 0x80000000u) return 0x7FC00000u;
    if (exp == 0xFF) return 0;
    double scaled = (exp & 1) == 0 ? F64((0x3FEull << 52) | ((u64)frac << 29)) : F64((0x3FDull << 52) | ((u64)frac << 29));
    u64 e = U64F(vr_rsqrt_est_d(scaled));
    return ((u32)((380 - exp) / 2) << 23) | (u32)((e >> 29) & 0x7FFFFF);
}
static inline u128 vf_recpe(u128 a_, int n) { V128 a = VV(a_); for (int i = 0; i < n; i++) a.w[i] = vr_recpe32(a.w[i]); return a.q; }
static inline u128 vf_rsqrte(u128 a_, int n) { V128 a = VV(a_); for (int i = 0; i < n; i++) a.w[i] = vr_rsqrte32(a.w[i]); return a.q; }
// VRECPS: 2 - a*b, VRSQRTS: (3 - a*b) / 2; infinity times zero gives 2 / 1.5
static inline u128 vf_recps(u128 a_, u128 b_, int n, int rsqrt) {
    V128 a = VV(a_), b = VV(b_), r = VV(0);
    for (int i = 0; i < n; i++) {
        float x = vr_ftz(a.f[i]), y = vr_ftz(b.f[i]);
        if ((isinf(x) && y == 0) || (x == 0 && isinf(y))) r.f[i] = rsqrt ? 1.5f : 2.0f;
        else { float p = vr_ftz(x * y); r.f[i] = vr_dn(vr_ftz(rsqrt ? (3.0f - p) / 2.0f : 2.0f - p)); }
    }
    return r.q;
}
static inline u128 vi_ceq(u128 a_, u128 b_, int bytes, int size) {
    V128 a = VV(a_), b = VV(b_), r = VV(0);
    for (int i = 0; i < size / bytes; i++) {
        if (bytes == 1) r.b[i] = a.b[i] == b.b[i] ? 0xFF : 0;
        else if (bytes == 2) r.h[i] = a.h[i] == b.h[i] ? 0xFFFF : 0;
        else r.w[i] = a.w[i] == b.w[i] ? 0xFFFFFFFFu : 0;
    }
    return r.q;
}
// VCVT fixed point <-> f32 (fbits 0 = integer): to float rounds to nearest, to fixed rounds
// toward zero and saturates, NaN -> 0
static inline u128 vr_fx2fp(u128 a_, int lanes, int fbits, int uns) {
    V128 a = VV(a_);
    for (int i = 0; i < lanes; i++) {
        double d = uns ? (double)a.w[i] : (double)a.sw[i];
        a.f[i] = (float)(d / (double)(1ull << fbits));
    }
    return a.q;
}
static inline u128 vr_fp2fx(u128 a_, int lanes, int fbits, int uns) {
    V128 a = VV(a_);
    for (int i = 0; i < lanes; i++) {
        double d = (double)vr_ftz(a.f[i]) * (double)(1ull << fbits);
        if (d != d) { a.w[i] = 0; continue; }
        d = trunc(d);
        if (uns) a.w[i] = d <= 0 ? 0 : d >= 4294967295.0 ? 0xFFFFFFFFu : (u32)d;
        else a.sw[i] = d >= 2147483647.0 ? INT32_MAX : d <= -2147483648.0 ? INT32_MIN : (s32)d;
    }
    return a.q;
}
// VSLI/VSRI: shift m's lanes and insert them into d, keeping d's bits the shift vacates
static inline u128 vr_sxi(u128 d_, u128 m_, int bytes, int shift, int size, int right) {
    V128 d = VV(d_), m = VV(m_);
    int bits = bytes * 8;
    for (int i = 0; i < size / bytes; i++) {
        u64 dv, mv, ones = bits == 64 ? ~0ull : ((1ull << bits) - 1);
        if (bytes == 1) { dv = d.b[i]; mv = m.b[i]; } else if (bytes == 2) { dv = d.h[i]; mv = m.h[i]; } else if (bytes == 4) { dv = d.w[i]; mv = m.w[i]; } else { dv = d.d[i]; mv = m.d[i]; }
        u64 mask, val;
        if (shift >= bits) { mask = 0; val = 0; }
        else if (right) { mask = ones >> shift; val = mv >> shift; }
        else { mask = (ones << shift) & ones; val = (mv << shift) & ones; }
        u64 r = (val & mask) | (dv & ~mask & ones);
        if (bytes == 1) d.b[i] = (u8)r; else if (bytes == 2) d.h[i] = (u16)r; else if (bytes == 4) d.w[i] = (u32)r; else d.d[i] = r;
    }
    return d.q;
}
// VREV: reverse the elements of `bytes` inside each region of `region` bytes
static inline u128 vr_rev(u128 a_, int bytes, int region, int size) {
    V128 a = VV(a_), r = VV(0);
    for (int base = 0; base < size; base += region)
        for (int e = 0; e < region / bytes; e++)
            for (int k = 0; k < bytes; k++) r.b[base + e * bytes + k] = a.b[base + region - (e + 1) * bytes + k];
    return r.q;
}
// VTRN: swaps d's odd lanes with m's even lanes
static inline void vr_trn(u128 *d_, u128 *m_, int bytes, int size) {
    V128 d = VV(*d_), m = VV(*m_);
    for (int i = 0; i + 1 < size / bytes; i += 2)
        for (int k = 0; k < bytes; k++) { u8 t = d.b[(i + 1) * bytes + k]; d.b[(i + 1) * bytes + k] = m.b[i * bytes + k]; m.b[i * bytes + k] = t; }
    *d_ = d.q; *m_ = m.q;
}
// ---- integer lanes. Lane i of `bytes` as a signed/unsigned 64-bit value, and setting it.
static inline s64 vl_get(const V128 *v, int bytes, int i, int uns) {
    switch (bytes) {
    case 1: return uns ? (s64)v->b[i] : (s64)v->sb[i];
    case 2: return uns ? (s64)v->h[i] : (s64)v->sh[i];
    case 4: return uns ? (s64)v->w[i] : (s64)v->sw[i];
    default: return (s64)v->d[i];
    }
}
static inline void vl_set(V128 *v, int bytes, int i, u64 x) {
    switch (bytes) {
    case 1: v->b[i] = (u8)x; break;
    case 2: v->h[i] = (u16)x; break;
    case 4: v->w[i] = (u32)x; break;
    default: v->d[i] = x; break;
    }
}
// saturate a (wide) value to `bytes` signed/unsigned; sets *q when it saturated (FPSCR.QC isn't kept)
static inline u64 vl_sat(__int128 x, int bytes, int uns) {
    int bits = bytes * 8;
    __int128 lo = uns ? 0 : -((__int128)1 << (bits - 1)), hi = uns ? (((__int128)1 << bits) - 1) : (((__int128)1 << (bits - 1)) - 1);
    return (u64)(x < lo ? lo : x > hi ? hi : x);
}
enum { VI_ADD, VI_SUB, VI_QADD, VI_QSUB, VI_MAX, VI_MIN, VI_CGT, VI_CGE, VI_CEQ, VI_TST, VI_SHL, VI_QSHL, VI_RSHL, VI_HADD, VI_RHADD, VI_HSUB, VI_ABD };
// two same-size vectors, lane by lane
static inline u128 vi_op(int op, u128 a_, u128 b_, int bytes, int size, int uns) {
    V128 a = VV(a_), b = VV(b_), r = VV(0);
    int bits = bytes * 8;
    u64 ones = bits == 64 ? ~0ull : ((1ull << bits) - 1);
    for (int i = 0; i < size / bytes; i++) {
        __int128 x = vl_get(&a, bytes, i, uns), y = vl_get(&b, bytes, i, uns);
        if (bytes == 8 && uns) { x = (__int128)a.d[i]; y = (__int128)b.d[i]; }
        u64 v = 0;
        switch (op) {
        case VI_ADD: v = (u64)(x + y); break;
        case VI_SUB: v = (u64)(x - y); break;
        case VI_QADD: v = vl_sat(x + y, bytes, uns); break;
        case VI_QSUB: v = vl_sat(x - y, bytes, uns); break;
        case VI_MAX: v = (u64)(x > y ? x : y); break;
        case VI_MIN: v = (u64)(x < y ? x : y); break;
        case VI_CGT: v = x > y ? ones : 0; break;
        case VI_CGE: v = x >= y ? ones : 0; break;
        case VI_CEQ: v = x == y ? ones : 0; break;
        case VI_TST: v = ((u64)x & (u64)y & ones) ? ones : 0; break;
        case VI_HADD: v = (u64)((x + y) >> 1); break;
        case VI_RHADD: v = (u64)((x + y + 1) >> 1); break;
        case VI_HSUB: v = (u64)((x - y) >> 1); break;
        case VI_ABD: v = (u64)(x > y ? x - y : y - x); break;
        case VI_SHL: case VI_QSHL: case VI_RSHL: {
            // shift by the signed low byte of y: left if positive, right if negative
            int s = (s8)(u8)vl_get(&b, bytes, i, 1);
            if (s >= 0) {
                if (op == VI_QSHL) v = s >= bits + 1 ? (x == 0 ? 0 : vl_sat(x < 0 ? -((__int128)1 << 100) : ((__int128)1 << 100), bytes, uns)) : vl_sat(x << s, bytes, uns);
                else v = s >= bits ? 0 : (u64)(x << s);
            } else {
                s = -s;
                if (op == VI_RSHL) v = s > bits ? 0 : (u64)((x + ((__int128)1 << (s - 1))) >> s);
                else v = s >= bits ? (u64)(x < 0 ? -1 : 0) : (u64)(x >> s);
            }
            break;
        }
        }
        vl_set(&r, bytes, i, v & ones);
    }
    return r.q;
}
// long (D x D -> Q, wide = 0) and wide (Q x D -> Q, wide = 1) add/sub: bytes is the narrow lane size
static inline u128 vi_addl(u128 a_, u128 b_, int bytes, int uns, int sub, int wide) {
    V128 a = VV(a_), b = VV(b_), r = VV(0);
    for (int i = 0; i < 8 / bytes; i++) {
        s64 x = vl_get(&a, wide ? bytes * 2 : bytes, i, uns), y = vl_get(&b, bytes, i, uns);
        vl_set(&r, bytes * 2, i, (u64)(sub ? x - y : x + y));
    }
    return r.q;
}
// unary: 0 abs, 1 neg, 2 clz, 3 cnt, 4 qabs, 5 qneg, 6 cls
static inline u128 vi_un(int op, u128 a_, int bytes, int size) {
    V128 a = VV(a_), r = VV(0);
    int bits = bytes * 8;
    for (int i = 0; i < size / bytes; i++) {
        s64 x = vl_get(&a, bytes, i, 0);
        u64 ux = (u64)vl_get(&a, bytes, i, 1), v = 0;
        switch (op) {
        case 0: v = (u64)(x < 0 ? -x : x); break;
        case 1: v = (u64)(-x); break;
        case 2: v = ux ? (u64)(__builtin_clzll(ux) - (64 - bits)) : (u64)bits; break;
        case 3: v = (u64)__builtin_popcountll(ux); break;
        case 4: v = vl_sat(x < 0 ? -(__int128)x : (__int128)x, bytes, 0); break;
        case 5: v = vl_sat(-(__int128)x, bytes, 0); break;
        case 6: { u64 y = (x < 0 ? ~ux : ux) & (bits == 64 ? ~0ull : ((1ull << bits) - 1)); v = y ? (u64)(__builtin_clzll(y) - (64 - bits) - 1) : (u64)(bits - 1); break; }
        }
        vl_set(&r, bytes, i, v);
    }
    return r.q;
}
// shift right by an immediate (1..bits): round adds the rounding bit; acc adds onto d (VSRA)
static inline u128 vi_shr(u128 d_, u128 a_, int bytes, int size, int shift, int uns, int round, int acc) {
    V128 a = VV(a_), d = VV(d_), r = VV(0);
    int bits = bytes * 8;
    for (int i = 0; i < size / bytes; i++) {
        __int128 x = vl_get(&a, bytes, i, uns);
        if (bytes == 8 && uns) x = (__int128)a.d[i];
        if (round) x += (__int128)1 << (shift - 1);
        u64 v = shift >= 128 ? 0 : (u64)(x >> shift);
        if (shift >= bits && !round) v = uns ? 0 : (u64)(x < 0 ? -1 : 0);
        if (acc) v += (u64)vl_get(&d, bytes, i, 1);
        vl_set(&r, bytes, i, v);
    }
    return r.q;
}
// shift left by an immediate; sat: 0 plain (VSHL), 1 VQSHL, 2 VQSHLU (signed in, unsigned out)
static inline u128 vi_shli(u128 a_, int bytes, int size, int shift, int uns, int sat) {
    V128 a = VV(a_), r = VV(0);
    for (int i = 0; i < size / bytes; i++) {
        __int128 x = vl_get(&a, bytes, i, uns);
        if (bytes == 8 && uns) x = (__int128)a.d[i];
        vl_set(&r, bytes, i, sat ? vl_sat(x << shift, bytes, sat == 2 ? 1 : uns) : (u64)(x << shift));
    }
    return r.q;
}
// narrowing Q -> D: bytes is the narrow lane size. mode 0 VMOVN, 1 VQMOVUN, 2 VQMOVN.S, 3 VQMOVN.U;
// shift > 0 with round: VSHRN/VRSHRN/VQSHRN... (shift right first)
static inline u128 vi_narrow(u128 a_, int bytes, int mode, int shift, int round) {
    V128 a = VV(a_), r = VV(0);
    for (int i = 0; i < 8 / bytes; i++) {
        int uns_in = mode == 3 || (mode == 0);
        __int128 x = vl_get(&a, bytes * 2, i, uns_in);
        if (bytes == 4 && uns_in) x = (__int128)a.d[i];
        if (shift) { if (round) x += (__int128)1 << (shift - 1); x >>= shift; }
        u64 v = mode == 0 ? (u64)x : vl_sat(x, bytes, mode != 2);
        vl_set(&r, bytes, i, v);
    }
    return r.q;
}
// VPADD (integer, D registers): pairs of a, then pairs of b
static inline u128 vi_padd(u128 a_, u128 b_, int bytes) {
    V128 a = VV(a_), b = VV(b_), r = VV(0);
    int n = 8 / bytes;
    for (int i = 0; i < n / 2; i++) {
        vl_set(&r, bytes, i, (u64)(vl_get(&a, bytes, 2 * i, 1) + vl_get(&a, bytes, 2 * i + 1, 1)));
        vl_set(&r, bytes, n / 2 + i, (u64)(vl_get(&b, bytes, 2 * i, 1) + vl_get(&b, bytes, 2 * i + 1, 1)));
    }
    return r.q;
}
// VPADDL / VPADAL: adjacent pairs widened; acc adds onto d
static inline u128 vi_paddl(u128 d_, u128 a_, int bytes, int size, int uns, int acc) {
    V128 a = VV(a_), d = VV(d_), r = VV(0);
    for (int i = 0; i < size / (bytes * 2); i++) {
        s64 v = vl_get(&a, bytes, 2 * i, uns) + vl_get(&a, bytes, 2 * i + 1, uns);
        vl_set(&r, bytes * 2, i, (u64)v + (acc ? (u64)vl_get(&d, bytes * 2, i, 1) : 0));
    }
    return r.q;
}
// VZIP / VUZP: both registers change
static inline void vr_zip(u128 *d_, u128 *m_, int bytes, int size, int unzip) {
    V128 d = VV(*d_), m = VV(*m_), x = VV(0), y = VV(0);
    int n = size / bytes;
    for (int i = 0; i < n; i++) {
        // the 2n lanes d0..dn-1, m0..mn-1 as one sequence
        if (!unzip) {
            const V128 *src = (i & 1) ? &m : &d;
            int k = i / 2;
            vl_set(&x, bytes, i, (u64)vl_get(src, bytes, k, 1));
            const V128 *src2 = (i & 1) ? &m : &d;
            vl_set(&y, bytes, i, (u64)vl_get(src2, bytes, n / 2 + k, 1));
        } else {
            int e = 2 * i, o = 2 * i + 1;
            vl_set(&x, bytes, i, (u64)vl_get(e < n ? &d : &m, bytes, e % n, 1));
            vl_set(&y, bytes, i, (u64)vl_get(o < n ? &d : &m, bytes, o % n, 1));
        }
    }
    *d_ = x.q; *m_ = y.q;
}
static inline u128 vr_bsl(u128 d, u128 n, u128 m) { return (d & n) | (~d & m); }
static inline u128 vr_bit(u128 d, u128 n, u128 m) { return (n & m) | (d & ~m); }
static inline u128 vr_bif(u128 d, u128 n, u128 m) { return (d & m) | (n & ~m); }
