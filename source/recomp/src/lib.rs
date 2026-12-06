//! PSVita Recomp Studio recompiler: Ghidra raw p-code (VitaExportPcode.java) -> C.
//!
//! Every Ghidra function becomes `void F_<addr>(VCtx *c)`. Guest registers live in `c->reg` at
//! Ghidra's register-space offsets (r0 = 32 ... s0/d0/q0 = 768), so sub-register aliasing (s/d/q)
//! is exact. P-code temporaries become C locals. Calls are host calls (the guest LR is still
//! written, so code that reads it works); returns are host returns. Anything the recompiler
//! can't do exactly makes the whole function stay out of the table, and the runtime runs it on
//! the CPU emulator instead.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{self, Read};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Vn {
    pub space: u8, // 0 const, 1 register, 2 ram, 3 unique
    pub size: u8,
    pub off: u64,
}

#[derive(Clone, Debug)]
pub struct Op {
    pub opc: u16,
    pub out: Option<Vn>,
    pub ins: Vec<Vn>,
}

#[derive(Clone, Debug)]
pub struct Instr {
    pub addr: u32,
    pub len: u8,
    pub thumb: bool,
    pub flows: Vec<u32>,
    pub ops: Vec<Op>,
}

#[derive(Clone, Debug)]
pub struct Func {
    pub entry: u32,
    pub name: String,
    pub instrs: Vec<Instr>,
}

/// Reads pcode.bin one function at a time.
pub struct Reader<R: Read> {
    r: R,
    pub userops: Vec<String>,
    pub nfuncs: u32,
    left: u32,
}

impl<R: Read> Reader<R> {
    pub fn new(mut r: R) -> io::Result<Self> {
        let mut magic = [0u8; 4];
        r.read_exact(&mut magic)?;
        if &magic != b"VPC1" {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "not a VPC1 p-code file"));
        }
        let mut s = Reader { r, userops: vec![], nfuncs: 0, left: 0 };
        let nu = s.u32()?;
        for _ in 0..nu {
            let n = s.utf()?;
            s.userops.push(n);
        }
        s.nfuncs = s.u32()?;
        s.left = s.nfuncs;
        Ok(s)
    }
    fn u8(&mut self) -> io::Result<u8> {
        let mut b = [0u8; 1];
        self.r.read_exact(&mut b)?;
        Ok(b[0])
    }
    fn u16(&mut self) -> io::Result<u16> {
        let mut b = [0u8; 2];
        self.r.read_exact(&mut b)?;
        Ok(u16::from_be_bytes(b))
    }
    fn u32(&mut self) -> io::Result<u32> {
        let mut b = [0u8; 4];
        self.r.read_exact(&mut b)?;
        Ok(u32::from_be_bytes(b))
    }
    fn u64(&mut self) -> io::Result<u64> {
        let mut b = [0u8; 8];
        self.r.read_exact(&mut b)?;
        Ok(u64::from_be_bytes(b))
    }
    fn utf(&mut self) -> io::Result<String> {
        let n = self.u16()? as usize;
        let mut b = vec![0u8; n];
        self.r.read_exact(&mut b)?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    }
    fn vn(&mut self) -> io::Result<Vn> {
        Ok(Vn { space: self.u8()?, size: self.u8()?, off: self.u64()? })
    }
    pub fn next_func(&mut self) -> io::Result<Option<Func>> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        let entry = self.u32()?;
        let name = self.utf()?;
        let ni = self.u32()?;
        let mut instrs = Vec::with_capacity(ni as usize);
        for _ in 0..ni {
            let addr = self.u32()?;
            let len = self.u8()?;
            let thumb = self.u8()? != 0;
            let nfl = self.u16()?;
            let mut flows = Vec::with_capacity(nfl as usize);
            for _ in 0..nfl {
                flows.push(self.u32()?);
            }
            let no = self.u16()?;
            let mut ops = Vec::with_capacity(no as usize);
            for _ in 0..no {
                let opc = self.u16()?;
                let has_out = self.u8()? != 0;
                let nin = self.u8()?;
                let out = if has_out { Some(self.vn()?) } else { None };
                let mut ins = Vec::with_capacity(nin as usize);
                for _ in 0..nin {
                    ins.push(self.vn()?);
                }
                ops.push(Op { opc, out, ins });
            }
            instrs.push(Instr { addr, len, thumb, flows, ops });
        }
        Ok(Some(Func { entry, name, instrs }))
    }
}

// Ghidra PcodeOp numbers
pub mod opc {
    pub const COPY: u16 = 1;
    pub const LOAD: u16 = 2;
    pub const STORE: u16 = 3;
    pub const BRANCH: u16 = 4;
    pub const CBRANCH: u16 = 5;
    pub const BRANCHIND: u16 = 6;
    pub const CALL: u16 = 7;
    pub const CALLIND: u16 = 8;
    pub const CALLOTHER: u16 = 9;
    pub const RETURN: u16 = 10;
    pub const INT_EQUAL: u16 = 11;
    pub const INT_NOTEQUAL: u16 = 12;
    pub const INT_SLESS: u16 = 13;
    pub const INT_SLESSEQUAL: u16 = 14;
    pub const INT_LESS: u16 = 15;
    pub const INT_LESSEQUAL: u16 = 16;
    pub const INT_ZEXT: u16 = 17;
    pub const INT_SEXT: u16 = 18;
    pub const INT_ADD: u16 = 19;
    pub const INT_SUB: u16 = 20;
    pub const INT_CARRY: u16 = 21;
    pub const INT_SCARRY: u16 = 22;
    pub const INT_SBORROW: u16 = 23;
    pub const INT_2COMP: u16 = 24;
    pub const INT_NEGATE: u16 = 25;
    pub const INT_XOR: u16 = 26;
    pub const INT_AND: u16 = 27;
    pub const INT_OR: u16 = 28;
    pub const INT_LEFT: u16 = 29;
    pub const INT_RIGHT: u16 = 30;
    pub const INT_SRIGHT: u16 = 31;
    pub const INT_MULT: u16 = 32;
    pub const INT_DIV: u16 = 33;
    pub const INT_SDIV: u16 = 34;
    pub const INT_REM: u16 = 35;
    pub const INT_SREM: u16 = 36;
    pub const BOOL_NEGATE: u16 = 37;
    pub const BOOL_XOR: u16 = 38;
    pub const BOOL_AND: u16 = 39;
    pub const BOOL_OR: u16 = 40;
    pub const FLOAT_EQUAL: u16 = 41;
    pub const FLOAT_NOTEQUAL: u16 = 42;
    pub const FLOAT_LESS: u16 = 43;
    pub const FLOAT_LESSEQUAL: u16 = 44;
    pub const FLOAT_NAN: u16 = 46;
    pub const FLOAT_ADD: u16 = 47;
    pub const FLOAT_DIV: u16 = 48;
    pub const FLOAT_MULT: u16 = 49;
    pub const FLOAT_SUB: u16 = 50;
    pub const FLOAT_NEG: u16 = 51;
    pub const FLOAT_ABS: u16 = 52;
    pub const FLOAT_SQRT: u16 = 53;
    pub const FLOAT_INT2FLOAT: u16 = 54;
    pub const FLOAT_FLOAT2FLOAT: u16 = 55;
    pub const FLOAT_TRUNC: u16 = 56;
    pub const FLOAT_CEIL: u16 = 57;
    pub const FLOAT_FLOOR: u16 = 58;
    pub const FLOAT_ROUND: u16 = 59;
    pub const PIECE: u16 = 62;
    pub const SUBPIECE: u16 = 63;
    pub const POPCOUNT: u16 = 72;
    pub const LZCOUNT: u16 = 73;
}
use opc::*;

/// C type for a value of `size` bytes.
fn cty(size: u8) -> &'static str {
    match size {
        1 => "u8",
        2 => "u16",
        3 | 4 => "u32",
        5..=8 => "u64",
        _ => "u128",
    }
}
fn sty(size: u8) -> &'static str {
    match size {
        1 => "s8",
        2 => "s16",
        3 | 4 => "s32",
        5..=8 => "s64",
        _ => "s128",
    }
}
fn bits(size: u8) -> u32 {
    size as u32 * 8
}
fn odd(size: u8) -> bool {
    !matches!(size, 1 | 2 | 4 | 8 | 16)
}
fn mask(size: u8, e: String) -> String {
    if odd(size) {
        format!("(({e}) & 0x{:x}ULL)", (1u64 << bits(size)) - 1)
    } else {
        e
    }
}

/// Why a function stays out of the table.
#[derive(Debug, Clone)]
pub struct Skip {
    pub addr: u32,
    pub reason: String,
}

/// Userops the runtime implements (anything else keeps the function on the CPU emulator).
pub fn userop_supported(name: &str) -> bool {
    matches!(
        name,
        "setISAMode"
            | "ExclusiveAccess"
            | "hasExclusiveAccess"
            | "coprocessor_movefromRt"
            | "DataMemoryBarrier"
            | "DataSynchronizationBarrier"
            | "InstructionSynchronizationBarrier"
            | "HintPreloadData"
            | "HintPreloadDataForWrite"
            | "HintPreloadInstruction"
            | "HintYield"
            | "WaitForEvent"
            | "SendEvent"
            | "ClearExclusiveLocal"
    )
}

/// NEON userops: the C expression for one (args: C expressions with their sizes; prev: the
/// output's current value, for accumulating ops). None: not exact here, the CPU emulator runs it.
pub fn neon_expr(name: &str, args: &[(String, u8)], osz: u8, prev: &str, insn: Option<u32>) -> Option<String> {
    let v = |i: usize| -> Option<(String, u8)> { args.get(i).cloned() };
    let lanes = osz as u32 / 4;
    let vec = osz == 8 || osz == 16;
    // a 4-byte operand next to a vector is a scalar lane: every lane gets it
    let opnd = |i: usize| -> Option<String> {
        let (e, sz) = v(i)?;
        if sz == osz { Some(format!("(u128){e}")) } else if sz == 4 && vec { Some(format!("vr_bcast32((u32){e})")) } else if sz == 8 && osz == 16 { Some(format!("(((u128)(u64){e} << 64) | (u64){e})")) } else { None }
    };
    let konst = |i: usize| -> Option<u64> { v(i).and_then(|(e, _)| e.trim_start_matches('(').split(")0x").nth(1).and_then(|h| u64::from_str_radix(h.trim_end_matches("ULL)"), 16).ok())) };
    // NEON U bit: bit 24 in ARM encodings (1111 001U), bit 28 in Thumb (111U 1111, first halfword high)
    let ubit = |w: u32| -> u32 { if (w >> 24) & 0xEF == 0xEF { (w >> 28) & 1 } else { (w >> 24) & 1 } };
    // a by-scalar operand (a lane value in 4 bytes) of `bytes` lanes, to every lane
    let scalar = |i: usize, bytes: u64| -> Option<String> {
        let (e, sz) = v(i)?;
        if sz != 4 { return None; }
        Some(match bytes { 2 => format!("vr_bcast32((u32)(u16){e} * 0x10001u)"), 4 => format!("vr_bcast32((u32){e})"), _ => return None })
    };
    let zero_or = |i: usize| -> Option<String> {
        if let Some((e, sz)) = v(i) { if sz != osz && konst(i) == Some(0) { let _ = e; return Some("(u128)0".into()); } }
        opnd(i)
    };
    Some(match name {
        "FloatVectorAdd" | "FloatVectorSub" | "FloatVectorMult" | "FloatVectorMin" | "FloatVectorMax" | "FloatVectorAbsoluteDifference" if vec => {
            let f = match name { "FloatVectorAdd" => "vf_add", "FloatVectorSub" => "vf_sub", "FloatVectorMult" => "vf_mul", "FloatVectorMin" => "vf_min", "FloatVectorMax" => "vf_max", _ => "vf_absdiff" };
            // fesize 4 = f16 lanes
            if konst(2) == Some(4) { return None; }
            format!("{f}({}, {}, {lanes})", opnd(0)?, opnd(1)?)
        }
        "FloatVectorCompareGreaterThan" | "FloatVectorCompareGreaterThanOrEqual" | "FloatVectorCompareEqual" if vec => {
            let f = match name { "FloatVectorCompareGreaterThan" => "vf_cgt", "FloatVectorCompareGreaterThanOrEqual" => "vf_cge", _ => "vf_ceq" };
            if args.len() == 3 && konst(2) == Some(4) { return None; }
            format!("{f}({}, {}, {lanes})", opnd(0)?, zero_or(1)?)
        }
        "FloatVectorMultiplyAccumulate" | "FloatVectorMultiplySubtract" if vec => {
            // args: n, m, fesize (2 = f32, 4 = f16), vector bytes
            if konst(2) == Some(4) { return None; }
            format!("vf_mla((u128){prev}, {}, {}, {lanes}, {})", opnd(0)?, opnd(1)?, (name == "FloatVectorMultiplySubtract") as u8)
        }
        "FloatVectorNeg" if vec => match konst(1)? {
            2 => format!("vf_neg({}, {lanes})", opnd(0)?),
            1 => format!("vi_neg({}, {}, {osz})", opnd(0)?, konst(2)?),
            _ => return None,
        },
        "FloatVectorAbsolute" if vec => format!("vf_abs({}, {lanes})", opnd(0)?),
        "FloatVectorPairwiseAdd" | "FloatVectorPairwiseMin" | "FloatVectorPairwiseMax" if osz == 8 => {
            let op = match name { "FloatVectorPairwiseAdd" => 0, "FloatVectorPairwiseMin" => 1, _ => 2 };
            format!("vf_padd({}, {}, {op})", opnd(0)?, opnd(1)?)
        }
        "VectorBitwiseSelect" | "VectorBitwiseInsertIfTrue" | "VectorBitwiseInsertIfFalse" if vec => {
            let f = match name { "VectorBitwiseSelect" => "vr_bsl", "VectorBitwiseInsertIfTrue" => "vr_bit", _ => "vr_bif" };
            format!("{f}({}, {}, {})", opnd(0)?, opnd(1)?, opnd(2)?)
        }
        "VectorGetElement" => format!("vr_get_element((u128){}, (u32){}, {})", v(0)?.0, v(1)?.0, konst(2)?),
        "VectorCopyLong" if osz == 16 => format!("vr_copy_long((u128){}, {}, {})", v(0)?.0, konst(1)?, konst(2)?),
        "VectorMultiplyAccumulate" | "VectorMultiplySubtract" if vec => {
            let bytes = konst(2)?;
            let sub = (name == "VectorMultiplySubtract") as u8;
            let (n, nsz) = v(0)?;
            if nsz == osz {
                // same size: (n, m, esize, 0) or by scalar (n, lane, esize)
                let m = if args.len() == 4 && konst(3) == Some(0) && v(1)?.1 == osz { format!("(u128){}", v(1)?.0) } else if args.len() == 3 { scalar(1, bytes)? } else { return None };
                format!("vi_mla((u128){prev}, (u128){n}, {m}, {bytes}, {osz}, {sub})")
            } else if osz == 16 && nsz == 8 {
                // long: (n, m, esize, udt) or by scalar (n, lane, esize) with U in the encoding
                let (m, uns) = if args.len() == 4 && v(1)?.1 == 8 { (format!("(u128){}", v(1)?.0), konst(3)? as u32) } else if args.len() == 3 { (scalar(1, bytes)?, ubit(insn?)) } else { return None };
                format!("vi_mlal((u128){prev}, (u128){n}, {m}, {bytes}, {uns}, {sub})")
            } else {
                return None;
            }
        }
        "VectorMultiply" if vec && args.len() == 3 && v(1)?.1 == 4 && v(0)?.1 != 4 => {
            // by scalar. Ghidra uses this for vmul.f32 too (F, bit 8) and drops vmull's U bit.
            let w = insn?;
            let bytes = konst(2)?;
            let (n, nsz) = v(0)?;
            if nsz == osz && (w >> 8) & 1 == 1 && bytes == 4 {
                format!("vf_mul((u128){n}, {}, {lanes})", scalar(1, 4)?)
            } else if nsz == osz {
                format!("vi_mul((u128){n}, {}, {bytes}, {osz})", scalar(1, bytes)?)
            } else if osz == 16 && nsz == 8 {
                format!("vi_mull((u128){n}, {}, {bytes}, {})", scalar(1, bytes)?, ubit(w))
            } else {
                return None;
            }
        }
        "VectorMultiply" if vec => {
            let bytes = konst(2)?;
            if args.len() == 4 && osz == 16 && v(0)?.1 == 8 && v(1)?.1 == 8 {
                format!("vi_mull((u128){}, (u128){}, {bytes}, {})", v(0)?.0, v(1)?.0, konst(3)?)
            } else if args.len() == 3 && v(0)?.1 == osz && v(1)?.1 == osz {
                format!("vi_mul((u128){}, (u128){}, {bytes}, {osz})", v(0)?.0, v(1)?.0)

            } else {
                return None;
            }
        }
        // ---- integer ops decoded from the encoding (Ghidra's p-code drops sizes/signedness)
        "VectorAdd" | "VectorSub" | "VectorMax" | "VectorMin" | "VectorTest" | "VectorPairwiseAdd" | "VectorHalvingAdd" | "VectorHalvingSubtract" | "VectorRoundHalvingAdd" | "VectorAbsoluteDifference"
            if vec && args.len() >= 2 =>
        {
            let w = insn?;
            let (u, sz) = (ubit(w), 1u64 << ((w >> 20) & 3));
            let (a8, b4) = ((w >> 8) & 0xF, (w >> 4) & 1);
            let (n, nsz) = v(0)?;
            let (m, msz) = v(1)?;
            if w & 0x0080_0000 == 0 {
                // three registers of one size
                if nsz != osz || msz != osz { return None; }
                let op = match (name, a8, b4, u) {
                    ("VectorAdd", 8, 0, 0) => "VI_ADD",
                    ("VectorSub", 8, 0, 1) => "VI_SUB",
                    ("VectorAdd", 0, 1, _) => "VI_QADD",
                    ("VectorSub", 2, 1, _) => "VI_QSUB",
                    ("VectorMax", 6, 0, _) => "VI_MAX",
                    ("VectorMin", 6, 1, _) => "VI_MIN",
                    ("VectorTest", 8, 1, 0) => "VI_TST",
                    ("VectorHalvingAdd", 0, 0, _) => "VI_HADD",
                    ("VectorRoundHalvingAdd", 1, 0, _) => "VI_RHADD",
                    ("VectorHalvingSubtract", 2, 0, _) => "VI_HSUB",
                    ("VectorAbsoluteDifference", 7, 0, _) => "VI_ABD",
                    ("VectorPairwiseAdd", 0xB, 1, 0) if osz == 8 => return Some(format!("vi_padd((u128){n}, (u128){m}, {sz})")),
                    _ => return None,
                };
                format!("vi_op({op}, (u128){n}, (u128){m}, {sz}, {osz}, {u})")
            } else if (name == "VectorAdd" || name == "VectorSub") && osz == 16 && msz == 8 && (w >> 20) & 3 != 3 {
                // VADDL / VADDW / VSUBL / VSUBW
                let wide = match (a8, name) { (0, "VectorAdd") | (2, "VectorSub") => 0, (1, "VectorAdd") | (3, "VectorSub") => 1, _ => return None };
                if (wide == 1) != (nsz == 16) { return None; }
                format!("vi_addl((u128){n}, (u128){m}, {sz}, {u}, {}, {wide})", (name == "VectorSub") as u8)
            } else {
                return None;
            }
        }
        // Ghidra: x = VQADD/VQSUB/VQMOVN...(..); x = SatQ(x, ..). The decoded op already saturated.
        "SatQ" if vec => {
            let w = insn?;
            let three_same_q = w & 0x0080_0010 == 0x10 && matches!((w >> 8) & 0xF, 0 | 2);
            let qmovn = (w >> 20) & 3 == 3 && (w >> 16) & 3 == 2 && (w >> 8) & 7 == 2 && (w >> 6) & 3 != 0 && w & 0x10 == 0;
            if !(three_same_q || qmovn) || v(0)?.1 != osz { return None; }
            format!("(u128){}", v(0)?.0)
        }
        "VectorCompareGreaterThan" | "VectorCompareGreaterThanOrEqual" if vec => {
            let w = insn?;
            let ge = (name == "VectorCompareGreaterThanOrEqual") as u8;
            let op = if ge == 1 { "VI_CGE" } else { "VI_CGT" };
            if w & 0x0080_0000 == 0 {
                // VCGT / VCGE registers: A = 0011, B = cmp kind
                if (w >> 8) & 0xF != 3 || (w >> 4) & 1 != ge as u32 { return None; }
                format!("vi_op({op}, {}, {}, {}, {osz}, {})", opnd(0)?, opnd(1)?, 1u64 << ((w >> 20) & 3), ubit(w))
            } else {
                // against zero (two-register misc, signed integer: F bit 10 clear)
                if (w >> 16) & 0x33 != 0x31 || (w >> 10) & 1 != 0 { return None; }
                format!("vi_op({op}, {}, {}, {}, {osz}, 0)", zero_or(0)?, zero_or(1)?, 1u64 << ((w >> 18) & 3))
            }
        }
        "VectorAbsolute" | "VectorCountLeadingZeros" | "VectorCountOneBits" if vec => {
            let w = insn?;
            if (w >> 20) & 3 != 3 || w & 0x10 != 0 { return None; }
            let (sel, op7) = ((w >> 16) & 3, (w >> 7) & 0xF);
            let op = match (name, sel, op7) {
                ("VectorAbsolute", 1, 6) => 0,
                ("VectorCountLeadingZeros", 0, 9) => 2,
                ("VectorCountOneBits", 0, 0xA) => 3,
                _ => return None,
            };
            format!("vi_un({op}, {}, {}, {osz})", opnd(0)?, 1u64 << ((w >> 18) & 3))
        }
        "VectorCopyNarrow" if osz == 8 => {
            let w = insn?;
            // two-register misc, A = 0010 (bits 17:16 = 10, 10:8 = 010), op = bits 7:6
            if (w >> 20) & 3 != 3 || (w >> 16) & 3 != 2 || (w >> 8) & 7 != 2 || w & 0x10 != 0 || v(0)?.1 != 16 { return None; }
            format!("vi_narrow((u128){}, {}, {}, 0, 0)", v(0)?.0, 1u64 << ((w >> 18) & 3), (w >> 6) & 3)
        }
        "VectorPairwiseAddLong" | "VectorPairwiseAddAccumulateLong" if vec => {
            let w = insn?;
            // two-register misc 00, bits 10:8 = 010 (VPADDL) / 110 (VPADAL), bit 7 = unsigned
            let acc = (w >> 10) & 1;
            if (w >> 20) & 3 != 3 || (w >> 16) & 3 != 0 || (w >> 8) & 3 != 2 || w & 0x10 != 0 { return None; }
            if (acc == 1) != (name == "VectorPairwiseAddAccumulateLong") { return None; }
            let (m, _) = args.iter().rev().find(|(e, s)| *s == osz && !(e.starts_with("((") && e.ends_with("ULL)")))?.clone();
            format!("vi_paddl((u128){prev}, (u128){m}, {}, {osz}, {}, {acc})", 1u64 << ((w >> 18) & 3), (w >> 7) & 1)
        }
        "VectorShiftRight" | "VectorRoundShiftRight" | "VectorShiftRightAccumulate" | "VectorRoundShiftRightAccumulate" | "VectorShiftLeft" if vec => {
            let w = insn?;
            let u = ubit(w);
            if w & 0x0080_0010 == 0x0080_0010 {
                // shift by immediate: element size from L and imm6
                let imm6 = (w >> 16) & 63;
                let bits = if w & 0x80 != 0 { 64 } else if imm6 & 32 != 0 { 32 } else if imm6 & 16 != 0 { 16 } else if imm6 & 8 != 0 { 8 } else { return None };
                let bytes = bits / 8;
                let rsh = if bits == 64 { 64 - imm6 } else { 2 * bits - imm6 };
                let lsh = if bits == 64 { imm6 } else { imm6 - bits };
                let (m, _) = args.iter().rev().find(|(e, s)| *s == osz && !(e.starts_with("((") && e.ends_with("ULL)")))?.clone();
                match ((w >> 8) & 0xF, name) {
                    (0, "VectorShiftRight") => format!("vi_shr(0, (u128){m}, {bytes}, {osz}, {rsh}, {u}, 0, 0)"),
                    (1, "VectorShiftRightAccumulate") => format!("vi_shr((u128){prev}, (u128){m}, {bytes}, {osz}, {rsh}, {u}, 0, 1)"),
                    (2, "VectorRoundShiftRight") => format!("vi_shr(0, (u128){m}, {bytes}, {osz}, {rsh}, {u}, 1, 0)"),
                    (3, "VectorRoundShiftRightAccumulate") => format!("vi_shr((u128){prev}, (u128){m}, {bytes}, {osz}, {rsh}, {u}, 1, 1)"),
                    (5, "VectorShiftLeft") if u == 0 => format!("vi_shli((u128){m}, {bytes}, {osz}, {lsh}, 0, 0)"),
                    (6, "VectorShiftLeft") if u == 1 => format!("vi_shli((u128){m}, {bytes}, {osz}, {lsh}, 0, 2)"),
                    (7, "VectorShiftLeft") => format!("vi_shli((u128){m}, {bytes}, {osz}, {lsh}, {u}, 1)"),
                    _ => return None,
                }
            } else if w & 0x0080_0000 == 0 && name == "VectorShiftLeft" {
                // by register: Ghidra passes (value, shift)
                let op = match ((w >> 8) & 0xF, (w >> 4) & 1) { (4, 0) => "VI_SHL", (4, 1) => "VI_QSHL", (5, 0) => "VI_RSHL", _ => return None };
                if v(0)?.1 != osz || v(1)?.1 != osz { return None; }
                format!("vi_op({op}, (u128){}, (u128){}, {}, {osz}, {u})", v(0)?.0, v(1)?.0, 1u64 << ((w >> 20) & 3))
            } else {
                return None;
            }
        }
        // VSLI/VSRI: (d, m, shift); the element size is in the encoding (L, imm6)
        "VectorShiftLeftInsert" | "VectorShiftRightInsert" if vec => {
            let w = insn?;
            let imm6 = (w >> 16) & 63;
            let bytes = if w & 0x80 != 0 { 8 } else if imm6 & 32 != 0 { 4 } else if imm6 & 16 != 0 { 2 } else if imm6 & 8 != 0 { 1 } else { return None };
            format!("vr_sxi({}, {}, {bytes}, {}, {osz}, {})", opnd(0)?, opnd(1)?, konst(2)?, (name == "VectorShiftRightInsert") as u8)
        }
        // VREV16/32/64: the region size is op (bits 8:7) in the encoding
        "vrev" if vec => {
            let region = match (insn? >> 7) & 3 { 0 => 8, 1 => 4, 2 => 2, _ => return None };
            let bytes = konst(1)?;
            if bytes >= region { return None; }
            format!("vr_rev({}, {bytes}, {region}, {osz})", opnd(0)?)
        }
        "VectorCompareEqual" if vec => {
            let bytes = konst(2)?;
            format!("vi_ceq({}, {}, {bytes}, {osz})", opnd(0)?, zero_or(1)?)
        }
        // vcvt between f32 and 32-bit integer / fixed point. ARMv7 form: (m, fbits, unsigned, rounding,
        // esize bits); ARMv8 form: (m, M, N, fbits, unsigned, rounding)
        "FixedToFP" | "FPToFixed" if osz == 4 || vec => {
            let (fbits, uns) = match args.len() {
                5 if konst(4) == Some(32) => (konst(1)?, konst(2)?),
                6 if konst(1) == Some(32) && konst(2) == Some(32) => (konst(3)?, konst(4)?),
                _ => return None,
            };
            if v(0)?.1 != osz || fbits > 32 { return None; }
            let f = if name == "FixedToFP" { "vr_fx2fp" } else { "vr_fp2fx" };
            format!("{f}((u128){}, {}, {fbits}, {uns})", v(0)?.0, osz / 4)
        }
        // vcvt with fraction bits. NEON (m, fbits): f32 lanes when bits 11:9 are 111 (110 is f16).
        // VFP (m, size bits, fbits): f32 when bits 11:8 are 1010; 16-bit fixed forms aren't done here.
        "VectorSignedFixedToFloat" | "VectorUnsignedFixedToFloat" | "VectorFloatToSignedFixed" | "VectorFloatToUnsignedFixed" => {
            let w = insn?;
            let (lanes, fb) = if args.len() == 2 && vec && (w >> 9) & 7 == 7 {
                (osz / 4, v(1)?.0)
            } else if args.len() == 3 && osz == 4 && konst(1) == Some(32) && (w >> 8) & 0xF == 0xA {
                (1, v(2)?.0)
            } else {
                return None;
            };
            if v(0)?.1 != osz { return None; }
            let f = if name.ends_with("ToFloat") { "vr_fx2fp" } else { "vr_fp2fx" };
            format!("{f}((u128){}, {lanes}, (int)({fb}), {})", v(0)?.0, name.contains("Unsigned") as u8)
        }
        "VectorSignedToFloat" | "VectorUnsignedToFloat" if osz == 4 || osz == 8 => {
            let (e, sz) = v(0)?;
            if sz != 2 && sz != 4 { return None; }
            format!("vr_i2f((u64){e}, {sz}, {}, {osz})", (name == "VectorUnsignedToFloat") as u8)
        }
        "VectorFloatToSigned" | "VectorFloatToUnsigned" if osz == 4 => {
            let (e, sz) = v(0)?;
            if sz != 4 && sz != 8 { return None; }
            let mode = v(1).map(|m| m.0).unwrap_or_else(|| "3".into());
            format!("vr_f2i((u64){e}, {sz}, {}, (int)({mode}))", (name == "VectorFloatToUnsigned") as u8)
        }
        "VectorReciprocalEstimate" | "VectorReciprocalSquareRootEstimate" if vec && konst(1) == Some(1) => {
            format!("{}({}, {lanes})", if name == "VectorReciprocalEstimate" { "vf_recpe" } else { "vf_rsqrte" }, opnd(0)?)
        }
        "VectorReciprocalStep" | "VectorReciprocalSquareRootStep" if vec => {
            format!("vf_recps({}, {}, {lanes}, {})", opnd(0)?, opnd(1)?, (name == "VectorReciprocalSquareRootStep") as u8)
        }
        _ => return None,
    })
}

/// The executable's loaded segments, for reading instruction words (Ghidra's p-code drops some
/// NEON element sizes the encoding has)
pub struct Image {
    segs: Vec<(u32, Vec<u8>)>,
}

impl Image {
    pub fn load(path: &std::path::Path) -> Option<Image> {
        let b = std::fs::read(path).ok()?;
        if b.len() < 52 || &b[0..4] != b"\x7fELF" { return None; }
        let u16_ = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as usize;
        let u32_ = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let (phoff, phentsize, phnum) = (u32_(28) as usize, u16_(42), u16_(44));
        let mut segs = vec![];
        for k in 0..phnum {
            let h = phoff + k * phentsize;
            if h + 32 > b.len() || u32_(h) != 1 { continue; }
            let (off, va, fsz) = (u32_(h + 4) as usize, u32_(h + 8), u32_(h + 16) as usize);
            if off + fsz <= b.len() { segs.push((va, b[off..off + fsz].to_vec())); }
        }
        Some(Image { segs })
    }
    fn u16_at(&self, a: u32) -> Option<u32> {
        let (va, d) = self.segs.iter().find(|(va, d)| a >= *va && ((a - *va) as usize) + 2 <= d.len())?;
        let o = (a - va) as usize;
        Some(u16::from_le_bytes([d[o], d[o + 1]]) as u32)
    }
    /// The instruction word: ARM as stored, Thumb-2 as (first halfword << 16) | second, so the
    /// NEON fields sit at the same bits in both
    pub fn word(&self, a: u32, thumb: bool) -> Option<u32> {
        let (lo, hi) = (self.u16_at(a)?, self.u16_at(a + 2)?);
        Some(if thumb { (lo << 16) | hi } else { (hi << 16) | lo })
    }
}

/// The mode a direct BL / BLX calls its target in (true = Thumb), from its encoding
pub fn call_mode(w: u32, thumb: bool) -> Option<bool> {
    if thumb {
        match w & 0xF800_D000 { 0xF000_D000 => Some(true), 0xF000_C000 => Some(false), _ => None }
    } else if w >> 25 == 0x7D {
        Some(true)
    } else if w & 0x0F00_0000 == 0x0B00_0000 {
        Some(false)
    } else {
        None
    }
}

/// VEXT.8 Qd,Qn,Qm,#imm: register-space byte offsets of Qd, Qn, Qm and the immediate (its p-code
/// has a 32-byte value)
fn vext_q(w: u32, thumb: bool) -> Option<(u32, u32, u32, u32)> {
    if w & 0xFFB0_0050 != if thumb { 0xEFB0_0040 } else { 0xF2B0_0040 } {
        return None;
    }
    let d = (w >> 18 & 0x10) | (w >> 12 & 0xF);
    let n = (w >> 3 & 0x10) | (w >> 16 & 0xF);
    let m = (w >> 1 & 0x10) | (w & 0xF);
    ((d | n | m) & 1 == 0).then_some((0x300 + 8 * d, 0x300 + 8 * n, 0x300 + 8 * m, w >> 8 & 0xF))
}

pub struct Emitter<'a> {
    pub image: Option<&'a Image>,
    pub userops: &'a [String],
    /// entry address -> thumb (every function in the table)
    pub entries: &'a HashMap<u32, bool>,
    /// import stub addresses
    pub stubs: &'a HashSet<u32>,
}

struct FnCtx<'a> {
    f: &'a Func,
    addrs: HashSet<u32>,
    uniq: BTreeMap<(u64, u8), String>,
    /// unique varnodes that overlap others of another size in an instruction (Sleigh bit-range
    /// writes become such pieces): they share a byte buffer, (buffer name, byte offset)
    ugrp: HashMap<(u64, u8), (String, u64)>,
}

impl<'a> Emitter<'a> {
    /// Checks that every op can be emitted exactly.
    pub fn check(&self, f: &Func) -> Result<(), String> {
        if !f.instrs.iter().any(|i| i.addr == f.entry) {
            return Err("no instruction at its entry".into());
        }
        if f.instrs.is_empty() {
            return Err("no instructions".into());
        }
        for i in &f.instrs {
            if self.image.and_then(|im| im.word(i.addr, i.thumb)).and_then(|w| vext_q(w, i.thumb)).is_some() {
                continue;
            }
            for op in &i.ops {
                for v in op.out.iter().chain(op.ins.iter()) {
                    if v.size > 16 {
                        return Err(format!("{:#x}: {}-byte value", i.addr, v.size));
                    }
                    if v.space > 3 {
                        return Err(format!("{:#x}: unknown space {}", i.addr, v.space));
                    }
                }
                match op.opc {
                    COPY | LOAD | STORE | BRANCH | CBRANCH | BRANCHIND | CALL | CALLIND | RETURN
                    | INT_EQUAL..=BOOL_OR | FLOAT_EQUAL..=FLOAT_LESSEQUAL | FLOAT_NAN..=FLOAT_ROUND
                    | PIECE | SUBPIECE | POPCOUNT | LZCOUNT => {}
                    CALLOTHER => {
                        let n = &self.userops[op.ins[0].off as usize];
                        if !userop_supported(n) {
                            let args: Vec<(String, u8)> = op.ins[1..].iter().map(|v| (if v.space == 0 { format!("((u32)0x{:x}ULL)", v.off) } else { "x".into() }, v.size)).collect();
                            let osz = op.out.map(|v| v.size).unwrap_or(0);
                            let insn = self.image.and_then(|im| im.word(i.addr, i.thumb));
                            let two_out = |w: Option<u32>| -> bool { (n == "VectorZip" || n == "VectorUnzip") && w.map(|w| (w >> 20) & 3 == 3 && (w >> 16) & 3 == 2 && w & 0x10 == 0 && (w >> 7) & 0xF == if n == "VectorZip" { 3 } else { 2 }).unwrap_or(false) };
                            let trn = (n == "VectorTranspose" || two_out(insn)) && op.ins.len() == 3 && op.ins[1].space == 1 && op.out.map(|v| v.space == 1 && v.size == op.ins[1].size).unwrap_or(false);
                            if std::env::var("VR_NO_NEON").is_ok() || (!trn && neon_expr(n, &args, osz, "p", insn).is_none()) {
                                return Err(format!("{:#x}: userop {n}", i.addr));
                            }
                        }
                    }
                    o => return Err(format!("{:#x}: p-code op {o}", i.addr)),
                }
                // float ops only on 4 and 8 byte values
                if (FLOAT_EQUAL..=FLOAT_ROUND).contains(&op.opc) && op.opc != FLOAT_INT2FLOAT {
                    if let Some(v) = op.ins.first() {
                        if v.size != 4 && v.size != 8 {
                            return Err(format!("{:#x}: {}-byte float", i.addr, v.size));
                        }
                    }
                }
                if matches!(op.opc, INT_MULT | INT_DIV | INT_SDIV | INT_REM | INT_SREM | INT_SCARRY | INT_SBORROW | INT_CARRY)
                    && op.ins.iter().any(|v| v.size > 8)
                {
                    return Err(format!("{:#x}: 128-bit arithmetic", i.addr));
                }
            }
        }
        Ok(())
    }

    fn rd(&self, fc: &FnCtx, v: &Vn) -> String {
        match v.space {
            0 => {
                if v.size > 8 {
                    format!("((u128)0x{:x}ULL)", v.off)
                } else {
                    let m = if v.size >= 8 { v.off } else { v.off & ((1u64 << bits(v.size)) - 1) };
                    format!("(({})0x{:x}ULL)", cty(v.size), m)
                }
            }
            1 => format!("RG({},{})", cty_store(v.size), v.off) + &odd_mask_suffix(v.size),
            2 => format!("LDM({},0x{:x}u)", cty_store(v.size), v.off as u32) + &odd_mask_suffix(v.size),
            _ => match fc.ugrp.get(&(v.off, v.size)) {
                Some((b, o)) => format!("UBR({}, {b}, {o}, {})", cty(v.size), v.size),
                None => fc.uniq[&(v.off, v.size)].clone(),
            },
        }
    }

    fn wr(&self, fc: &FnCtx, v: &Vn, e: &str) -> String {
        match v.space {
            1 => {
                if odd(v.size) {
                    format!("STB(c->reg+{}, {}, {});", v.off, e, v.size)
                } else {
                    format!("RG({},{}) = {};", cty(v.size), v.off, e)
                }
            }
            2 => {
                if odd(v.size) {
                    format!("STB(c->mem+0x{:x}u, {}, {});", v.off as u32, e, v.size)
                } else {
                    format!("STM({},0x{:x}u, {});", cty(v.size), v.off as u32, e)
                }
            }
            3 => match fc.ugrp.get(&(v.off, v.size)) {
                Some((b, o)) => format!("UBW({}, {b}, {o}, {}, {e});", cty(v.size), v.size),
                None => format!("{} = {};", fc.uniq[&(v.off, v.size)], e),
            },
            _ => format!("/* write to constant */ (void)({e});"),
        }
    }

    /// Emits one function. `out` gets the C body.
    pub fn emit(&self, f: &Func, out: &mut String) {
        let mut fc = FnCtx { f, addrs: f.instrs.iter().map(|i| i.addr).collect(), uniq: BTreeMap::new(), ugrp: HashMap::new() };
        let mut overlapping: BTreeSet<(u64, u8)> = BTreeSet::new();
        for i in &f.instrs {
            let mut keys: BTreeSet<(u64, u8)> = BTreeSet::new();
            for op in &i.ops {
                for v in op.out.iter().chain(op.ins.iter()) {
                    if v.space == 3 {
                        let n = format!("u{:x}_{}", v.off, v.size);
                        fc.uniq.entry((v.off, v.size)).or_insert(n);
                        keys.insert((v.off, v.size));
                    }
                }
            }
            let ks: Vec<_> = keys.into_iter().collect();
            for a in 0..ks.len() {
                for b in a + 1..ks.len() {
                    let ((ao, asz), (bo, bsz)) = (ks[a], ks[b]);
                    if ao < bo + bsz as u64 && bo < ao + asz as u64 {
                        overlapping.insert(ks[a]);
                        overlapping.insert(ks[b]);
                    }
                }
            }
        }
        // merge the overlapping keys' byte ranges into buffers
        let mut bufs: Vec<(u64, u64)> = vec![];
        for &(o, sz) in &overlapping {
            let end = o + sz as u64;
            match bufs.last_mut() {
                Some(last) if o < last.1 => last.1 = last.1.max(end),
                _ => bufs.push((o, end)),
            }
        }
        for &(o, sz) in &overlapping {
            let &(bo, _) = bufs.iter().find(|(bo, be)| o >= *bo && o < *be).unwrap();
            fc.uniq.remove(&(o, sz));
            fc.ugrp.insert((o, sz), (format!("ub{:x}", bo), o - bo));
        }
        let _ = writeln!(out, "// {}", f.name.replace('\n', " "));
        let _ = writeln!(out, "void F_{:08x}(VCtx *c) {{", f.entry);
        if self.stubs.contains(&f.entry) {
            let _ = writeln!(out, "  vr_import(c, 0x{:08x}u);\n}}\n", f.entry);
            return;
        }
        let thumb = f.instrs.iter().find(|i| i.addr == f.entry).map(|i| i.thumb).unwrap_or(true);
        let _ = writeln!(out, "  VR_ENTRY(0x{:08x}u, {});", f.entry, thumb as u8);
        let _ = writeln!(out, "  const u32 entry_lr = RG(u32,88);  (void)entry_lr;");
        // locals: declare by C type
        let mut by_ty: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
        for ((_, sz), n) in &fc.uniq {
            by_ty.entry(cty(*sz)).or_default().push(n);
        }
        for (t, ns) in by_ty {
            for chunk in ns.chunks(12) {
                let list: Vec<String> = chunk.iter().map(|n| format!("{n} = 0")).collect();
                let _ = writeln!(out, "  {t} {};", list.join(", "));
            }
        }
        for (bo, be) in &bufs {
            let _ = writeln!(out, "  VR_ALIGN16 u8 ub{:x}[{}] = {{0}};", bo, (be - bo + 15) / 16 * 16);
        }
        // the entry may not be the first instruction
        if f.instrs[0].addr != f.entry {
            let _ = writeln!(out, "  goto I_{:08x};", f.entry);
        }
        let has_ind = f.instrs.iter().any(|i| i.ops.iter().any(|o| o.opc == BRANCHIND));
        if has_ind {
            let _ = writeln!(out, "  u32 jt_ = 0;");
        }
        let n = f.instrs.len();
        for (k, ins) in f.instrs.iter().enumerate() {
            self.emit_instr(&fc, ins, out);
            let next = ins.addr.wrapping_add(ins.len as u32);
            let falls = !ins.ops.iter().any(|o| matches!(o.opc, BRANCH | BRANCHIND | RETURN) && is_last_flow(ins, o));
            if falls && (k + 1 >= n || f.instrs[k + 1].addr != next) {
                // falls off this run of instructions
                if fc.addrs.contains(&next) {
                    let _ = writeln!(out, "  goto I_{next:08x};");
                } else {
                    let _ = writeln!(out, "  {}", self.tail(next, ins.thumb));
                }
            }
        }
        if has_ind {
            let _ = writeln!(out, "D_all:\n  switch (jt_ & ~1u) {{");
            for i in &f.instrs {
                let _ = writeln!(out, "    case 0x{0:08x}u: goto I_{0:08x};", i.addr);
            }
            let _ = writeln!(out, "    default: break;\n  }}\n  vr_call(c, jt_);\n  return;");
        }
        let _ = writeln!(out, "}}\n");
    }

    fn call_expr(&self, target: u32, thumb: bool) -> String {
        if self.entries.contains_key(&target) {
            format!("F_{target:08x}(c);")
        } else {
            format!("vr_call(c, 0x{:08x}u);", target | thumb as u32)
        }
    }
    fn tail(&self, target: u32, thumb: bool) -> String {
        format!("{{ {} return; }}", self.call_expr(target, thumb))
    }

    fn emit_instr(&self, fc: &FnCtx, ins: &Instr, out: &mut String) {
        let _ = writeln!(out, "I_{:08x}:", ins.addr);
        // VR_TRACE=<lo>-<hi> (hex) when recompiling: those instructions log their registers (the same
        // lines Vita3K's VITA_TRACE_RANGE writes for the emulator)
        static TRACE: std::sync::OnceLock<(u32, u32)> = std::sync::OnceLock::new();
        let (tlo, thi) = *TRACE.get_or_init(|| {
            std::env::var("VR_TRACE").ok().and_then(|r| { let (a, b) = r.split_once('-')?; Some((u32::from_str_radix(a, 16).ok()?, u32::from_str_radix(b, 16).ok()?)) }).unwrap_or((0, 0))
        });
        if ins.addr >= tlo && ins.addr < thi {
            let _ = writeln!(out, "  vr_trace(c, 0x{:08x}u);", ins.addr);
        }
        if let Some((d, n, m, imm)) = self.image.and_then(|im| im.word(ins.addr, ins.thumb)).and_then(|w| vext_q(w, ins.thumb)) {
            let _ = writeln!(out, "  {{ u8 b_[32]; memcpy(b_, c->reg + {n}, 16); memcpy(b_ + 16, c->reg + {m}, 16); memcpy(c->reg + {d}, b_ + {imm}, 16); }}");
            return;
        }
        // MOVW/MOVT: the loader rewrites these when they reference an imported variable (possibly
        // only when the module providing it loads), so the immediate comes from the code in memory
        if let Some(w) = self.image.and_then(|im| im.word(ins.addr, ins.thumb)) {
            let mov = if ins.thumb {
                match w & 0xFBF0_8000 { 0xF240_0000 => Some((false, (w >> 8) & 0xF)), 0xF2C0_0000 => Some((true, (w >> 8) & 0xF)), _ => None }
            } else if w >> 28 == 0xE {
                match w & 0x0FF0_0000 { 0x0300_0000 => Some((false, (w >> 12) & 0xF)), 0x0340_0000 => Some((true, (w >> 12) & 0xF)), _ => None }
            } else {
                None
            };
            if let Some((top, rd)) = mov {
                if rd < 13 || rd == 14 {
                    let r = 32 + 4 * rd;
                    let imm = format!("vr_imm16(c, 0x{:08x}u, {})", ins.addr, ins.thumb as u8);
                    if top {
                        let _ = writeln!(out, "  RG(u32,{r}) = (RG(u32,{r}) & 0xFFFFu) | ({imm} << 16);");
                    } else {
                        let _ = writeln!(out, "  RG(u32,{r}) = {imm};");
                    }
                    return;
                }
            }
        }
        let nops = ins.ops.len();
        // p-code-relative branch targets in this instruction
        let mut targets: BTreeSet<usize> = BTreeSet::new();
        for (k, op) in ins.ops.iter().enumerate() {
            if matches!(op.opc, BRANCH | CBRANCH) && op.ins[0].space == 0 {
                targets.insert(rel_target(k, &op.ins[0]));
            }
        }
        let names: Vec<&str> = ins.ops.iter().map(|o| if o.opc == CALLOTHER { self.userops[o.ins[0].off as usize].as_str() } else { "" }).collect();
        let is_strex = names.contains(&"hasExclusiveAccess");
        // Ghidra's ARM-mode LDREX{,B,H,D} has no ExclusiveAccess op: the encoding says it is one
        let arm_ldrex = !ins.thumb && self.image.and_then(|im| im.word(ins.addr, false)).map(|w| w & 0x0F90_0FFF == 0x0190_0F9F).unwrap_or(false) && !names.contains(&"ExclusiveAccess");
        let is_ldrex = names.contains(&"ExclusiveAccess") || arm_ldrex;
        let mut skip_stores = false;
        let mut nload = 0;
        let next = ins.addr.wrapping_add(ins.len as u32);
        let lbl = |k: usize| format!("P_{:08x}_{}", ins.addr, k);
        let goto_rel = |k: usize| -> String {
            if k >= nops {
                // inst_next
                format!("goto I_{next:08x};")
            } else {
                format!("goto {};", lbl(k))
            }
        };
        let mut need_next_label = false;
        // Ghidra clears bit 0 of indirect targets and keeps the Thumb state in TB (offset 105)
        let sets_tb = ins.ops.iter().any(|o| o.out.map(|v| v.space == 1 && v.off == 105).unwrap_or(false));
        let ind = |e: String| -> String {
            if sets_tb { format!("(((u32)({e}) & ~1u) | (RG(u8,105) & 1u))") } else if ins.thumb { format!("((u32)({e}) | 1u)") } else { format!("(u32)({e})") } // MOV PC stays in Thumb
        };
        for (k, op) in ins.ops.iter().enumerate() {
            if targets.contains(&k) {
                let _ = writeln!(out, "{}:;", lbl(k));
            }
            let a = |j: usize| self.rd(fc, &op.ins[j]);
            let o = op.out.as_ref();
            let osz = o.map(|v| v.size).unwrap_or(0);
            let set = |e: String| -> String { self.wr(fc, o.unwrap(), &mask(osz, e)) };
            let s: String = match op.opc {
                COPY => set(conv(a(0), op.ins[0].size, osz)),
                // Ghidra space IDs have the space type in the low 4 bits; 4 = register (NEON scalar
                // operands with a computed lane, like vdup d3[1], load from the register file)
                // Sleigh's `export *[const]:N x` loads from the constant space: the value is x
                LOAD if op.ins[0].off & 0xF == 0 => set(format!("(({})({}))", cty(osz), a(1))),
                LOAD if op.ins[0].off & 0xF == 4 => set(format!("RGX({}, {}, {})", cty(osz), a(1), osz)),
                STORE if op.ins[0].off & 0xF == 4 && !skip_stores => {
                    let v = &op.ins[2];
                    format!("RGX_ST({}, {}, {});", cty(v.size), a(1), a(2))
                }
                LOAD => {
                    let ld = if odd(osz) { format!("LDB(c->mem + (u32)({}), {})", a(1), osz) } else { format!("LD({}, {})", cty(osz), a(1)) };
                    let mut s = if arm_ldrex && nload == 0 { format!("vr_excl_mark(c, (u32)({})); {}", a(1), set(ld)) } else { set(ld) };
                    if is_ldrex {
                        let _ = write!(s, " vr_excl_val(c, {nload}, (u64){});", self.rd(fc, o.unwrap()));
                        nload += 1;
                    }
                    s
                }
                STORE => {
                    if skip_stores {
                        String::new()
                    } else {
                        let v = &op.ins[2];
                        if odd(v.size) {
                            format!("STB(c->mem + (u32)({}), {}, {});", a(1), a(2), v.size)
                        } else {
                            format!("ST({}, {}, {});", cty(v.size), a(1), a(2))
                        }
                    }
                }
                BRANCH => {
                    let t = &op.ins[0];
                    if t.space == 0 {
                        goto_rel(rel_target(k, t))
                    } else {
                        let ta = t.off as u32;
                        if ta == next {
                            need_next_label = true;
                        }
                        if fc.addrs.contains(&ta) { format!("goto I_{ta:08x};") } else { self.tail(ta, ins.thumb) }
                    }
                }
                CBRANCH => {
                    let t = &op.ins[0];
                    let body = if t.space == 0 {
                        goto_rel(rel_target(k, t))
                    } else {
                        let ta = t.off as u32;
                        if fc.addrs.contains(&ta) { format!("goto I_{ta:08x};") } else { self.tail(ta, ins.thumb) }
                    };
                    format!("if ({}) {}", a(1), body)
                }
                BRANCHIND => {
                    let mut s = format!("{{ const u32 t_ = {}; ", ind(a(0)));
                    s += "if ((t_ & ~1u) == (entry_lr & ~1u)) return; ";
                    let local: Vec<u32> = ins.flows.iter().copied().filter(|x| fc.addrs.contains(x)).collect();
                    if !local.is_empty() {
                        s += "switch (t_ & ~1u) { ";
                        for x in &local {
                            let _ = write!(s, "case 0x{x:08x}u: goto I_{x:08x}; ");
                        }
                        s += "default: break; } ";
                    }
                    // anywhere else in this function (a jump Ghidra didn't resolve), or out of it
                    s += "jt_ = t_; goto D_all; }";
                    s
                }
                CALL => {
                    let t = &op.ins[0];
                    let ta = t.off as u32;
                    let th = self.entries.get(&ta).copied().unwrap_or_else(|| {
                        self.image.and_then(|im| im.word(ins.addr, ins.thumb)).and_then(|w| call_mode(w, ins.thumb)).unwrap_or(ins.thumb)
                    });
                    self.call_expr(ta, th)
                }
                CALLIND => format!("vr_call(c, {});", ind(a(0))),
                RETURN => "return;".into(),
                INT_EQUAL => set(format!("({} == {})", a(0), a(1))),
                INT_NOTEQUAL => set(format!("({} != {})", a(0), a(1))),
                INT_LESS => set(format!("({} < {})", a(0), a(1))),
                INT_LESSEQUAL => set(format!("({} <= {})", a(0), a(1))),
                INT_SLESS => set(format!("({} < {})", sx(a(0), op.ins[0].size), sx(a(1), op.ins[1].size))),
                INT_SLESSEQUAL => set(format!("({} <= {})", sx(a(0), op.ins[0].size), sx(a(1), op.ins[1].size))),
                INT_ZEXT => set(format!("(({}){})", cty(osz), a(0))),
                INT_SEXT => set(format!("(({})({}){})", cty(osz), sty(osz), sx(a(0), op.ins[0].size))),
                INT_ADD => set(format!("({})({} + {})", cty(osz), a(0), a(1))),
                INT_SUB => set(format!("({})({} - {})", cty(osz), a(0), a(1))),
                INT_MULT => set(format!("({})({} * {})", cty(osz), widen(a(0), osz), a(1))),
                INT_AND => set(format!("({} & {})", a(0), a(1))),
                INT_OR => set(format!("({} | {})", a(0), a(1))),
                INT_XOR => set(format!("({} ^ {})", a(0), a(1))),
                INT_NEGATE => set(format!("({})~{}", cty(osz), a(0))),
                INT_2COMP => set(format!("({})(0 - {})", cty(osz), a(0))),
                INT_CARRY => {
                    let sz = op.ins[0].size;
                    set(format!("({} < {})", mask(sz, format!("({})({} + {})", cty(sz), a(0), a(1))), a(0)))
                }
                INT_SCARRY => {
                    let sz = op.ins[0].size;
                    set(format!("vr_scarry({}, {}, {})", a(0), a(1), bits(sz)))
                }
                INT_SBORROW => {
                    let sz = op.ins[0].size;
                    set(format!("vr_sborrow({}, {}, {})", a(0), a(1), bits(sz)))
                }
                INT_LEFT => set(format!("({})(({}) >= {} ? 0 : (({}){} << ({})))", cty(osz), a(1), bits(osz), cty(osz), a(0), a(1))),
                INT_RIGHT => set(format!("({})(({}) >= {} ? 0 : ({} >> ({})))", cty(osz), a(1), bits(osz), a(0), a(1))),
                INT_SRIGHT => {
                    let s0 = sx(a(0), op.ins[0].size);
                    set(format!("({})(({}) >= {} ? ({} >> {}) : ({} >> ({})))", cty(osz), a(1), bits(osz), s0, bits(osz) - 1, s0, a(1)))
                }
                INT_DIV => set(format!("({})(({}) == 0 ? 0 : {} / {})", cty(osz), a(1), a(0), a(1))),
                INT_REM => set(format!("({})(({}) == 0 ? 0 : {} % {})", cty(osz), a(1), a(0), a(1))),
                INT_SDIV => set(format!("({})vr_sdiv{}({}, {})", cty(osz), bits(op.ins[0].size).max(32).min(64), sx(a(0), op.ins[0].size), sx(a(1), op.ins[1].size))),
                INT_SREM => set(format!("({})vr_srem{}({}, {})", cty(osz), bits(op.ins[0].size).max(32).min(64), sx(a(0), op.ins[0].size), sx(a(1), op.ins[1].size))),
                BOOL_NEGATE => set(format!("(u8)!{}", a(0))),
                BOOL_AND => set(format!("(u8)({} & {})", a(0), a(1))),
                BOOL_OR => set(format!("(u8)({} | {})", a(0), a(1))),
                BOOL_XOR => set(format!("(u8)({} ^ {})", a(0), a(1))),
                FLOAT_EQUAL | FLOAT_NOTEQUAL | FLOAT_LESS | FLOAT_LESSEQUAL => {
                    let sz = op.ins[0].size;
                    let cmp = match op.opc { FLOAT_EQUAL => "==", FLOAT_NOTEQUAL => "!=", FLOAT_LESS => "<", _ => "<=" };
                    set(format!("({} {} {})", fl(a(0), sz), cmp, fl(a(1), sz)))
                }
                FLOAT_NAN => {
                    let sz = op.ins[0].size;
                    set(format!("(u8)isnan({})", fl(a(0), sz)))
                }
                FLOAT_ADD | FLOAT_SUB | FLOAT_MULT | FLOAT_DIV => {
                    let sz = op.ins[0].size;
                    let o2 = match op.opc { FLOAT_ADD => "+", FLOAT_SUB => "-", FLOAT_MULT => "*", _ => "/" };
                    set(unfl(format!("({} {} {})", fl(a(0), sz), o2, fl(a(1), sz)), osz))
                }
                FLOAT_NEG => set(unfl(format!("(-{})", fl(a(0), osz)), osz)),
                FLOAT_ABS => set(unfl(format!("{}({})", if osz == 4 { "fabsf" } else { "fabs" }, fl(a(0), osz)), osz)),
                FLOAT_SQRT => set(unfl(format!("{}({})", if osz == 4 { "sqrtf" } else { "sqrt" }, fl(a(0), osz)), osz)),
                FLOAT_CEIL => set(unfl(format!("{}({})", if osz == 4 { "ceilf" } else { "ceil" }, fl(a(0), osz)), osz)),
                FLOAT_FLOOR => set(unfl(format!("{}({})", if osz == 4 { "floorf" } else { "floor" }, fl(a(0), osz)), osz)),
                FLOAT_ROUND => set(unfl(format!("{}({})", if osz == 4 { "roundf" } else { "round" }, fl(a(0), osz)), osz)),
                FLOAT_INT2FLOAT => {
                    let ft = if osz == 4 { "float" } else { "double" };
                    set(unfl(format!("(({}){})", ft, sx(a(0), op.ins[0].size)), osz))
                }
                FLOAT_FLOAT2FLOAT => {
                    let ft = if osz == 4 { "float" } else { "double" };
                    set(unfl(format!("(({}){})", ft, fl(a(0), op.ins[0].size)), osz))
                }
                FLOAT_TRUNC => {
                    // Ghidra gives VCVTR (bit 7 clear: FPSCR rounding) the same trunc as VCVT
                    let w = self.image.and_then(|im| im.word(ins.addr, ins.thumb)).unwrap_or(0);
                    let vcvtr = w & 0x0FBE_0ED0 == 0x0EBC_0A40 && osz == 4;
                    let f = if vcvtr { "vr_fround_s32".to_string() } else { format!("vr_ftrunc_s{}", bits(osz).max(32)) };
                    set(format!("({}){f}({})", cty(osz), fl_d(a(0), op.ins[0].size)))
                }
                PIECE => {
                    let lo = op.ins[1].size;
                    set(format!("((({}){} << {}) | ({}){})", cty(osz), a(0), bits(lo), cty(osz), a(1)))
                }
                SUBPIECE => {
                    let sh = op.ins[1].off as u32 * 8;
                    if sh >= bits(op.ins[0].size) {
                        set("0".into())
                    } else {
                        set(format!("(({})({} >> {}))", cty(osz), a(0), sh))
                    }
                }
                POPCOUNT => set(format!("({})vr_popcount((u128){})", cty(osz), a(0))),
                LZCOUNT => set(format!("({})vr_lzcount((u64){}, {})", cty(osz), a(0), bits(op.ins[0].size))),
                CALLOTHER => {
                    let name = names[k];
                    let args: Vec<String> = (1..op.ins.len()).map(|j| a(j)).collect();
                    match name {
                        "setISAMode" | "HintPreloadData" | "HintPreloadDataForWrite" | "HintPreloadInstruction" | "HintYield" | "WaitForEvent" | "SendEvent" => String::new(),
                        "DataMemoryBarrier" | "DataSynchronizationBarrier" | "InstructionSynchronizationBarrier" => "__sync_synchronize();".into(),
                        "ClearExclusiveLocal" => "vr_excl_clear(c);".into(),
                        "ExclusiveAccess" => format!("vr_excl_mark(c, (u32)({}));", args[0]),
                        "hasExclusiveAccess" => {
                            // fuse with the store(s) after it: one compare-and-swap
                            let stores: Vec<&Op> = ins.ops[k + 1..].iter().filter(|o| o.opc == STORE).collect();
                            skip_stores = true;
                            let e = match stores.len() {
                                1 => {
                                    let v = &stores[0].ins[2];
                                    // strexb/strexh narrow the value after this op: take it un-narrowed
                                    let src = ins.ops[k + 1..].iter()
                                        .find(|o| o.opc == SUBPIECE && o.ins[1].off == 0 && o.out.map(|u| u.space == v.space && u.off == v.off && u.size == v.size).unwrap_or(false))
                                        .map(|o| o.ins[0]).unwrap_or(*v);
                                    format!("vr_strex(c, (u32)({}), (u64){}, {})", args[0], self.rd(fc, &src), v.size)
                                }
                                2 => {
                                    let (v0, v1) = (&stores[0].ins[2], &stores[1].ins[2]);
                                    format!("vr_strex(c, (u32)({}), ((u64){} << 32) | (u64){}, 8)", args[0], self.rd(fc, v1), self.rd(fc, v0))
                                }
                                _ => "0".into(),
                            };
                            set(e)
                        }
                        "coprocessor_movefromRt" => {
                            // (cp, opc1, opc2, CRn, CRm): CRn/CRm are cr registers; pass their offsets
                            let off = |j: usize| if op.ins[j].space == 1 { format!("{}", op.ins[j].off) } else { a(j) };
                            let e = format!("vr_mrc(c, {}, {}, {}, {}, {})", args[0], args[1], args.get(2).cloned().unwrap_or("0".into()), if op.ins.len() > 4 { off(4) } else { "0".into() }, if op.ins.len() > 5 { off(5) } else { "0".into() });
                            if o.is_some() { set(e) } else { format!("(void){e};") }
                        }
                        _ => {
                            let sized: Vec<(String, u8)> = (1..op.ins.len()).map(|j| (a(j), op.ins[j].size)).collect();
                            let prev = o.map(|v| self.rd(fc, v)).unwrap_or_default();
                            let insn = self.image.and_then(|im| im.word(ins.addr, ins.thumb));
                            if (name == "VectorTranspose" || name == "VectorZip" || name == "VectorUnzip") && o.is_some() && op.ins[1].space == 1 {
                                // VTRN / VZIP / VUZP write both registers; Ghidra only shows Dd = f(Dm)
                                let m = &op.ins[1];
                                let (dv, mv) = (o.unwrap(), self.rd(fc, m));
                                let call = match name {
                                    "VectorTranspose" => format!("vr_trn(&d_, &m_, {}, {osz})", a(2)),
                                    _ => format!("vr_zip(&d_, &m_, {}, {osz}, {})", 1u64 << ((insn.unwrap_or(0) >> 18) & 3), (name == "VectorUnzip") as u8),
                                };
                                format!("{{ u128 d_ = (u128){prev}, m_ = (u128){mv}; {call}; {} {} }}", self.wr(fc, dv, &format!("({})d_", cty(osz))), self.wr(fc, m, &format!("({})m_", cty(osz))))
                            } else {
                            match neon_expr(name, &sized, osz, &prev, insn) {
                                Some(e) if o.is_some() => set(format!("({}){}", cty(osz), e)),
                                _ => format!("vr_unimpl(c, 0x{:08x}u); return;", ins.addr),
                            }
                            }
                        }
                    }
                }
                _ => format!("vr_unimpl(c, 0x{:08x}u); return;", ins.addr),
            };
            if !s.is_empty() {
                let _ = writeln!(out, "  {s}");
            }
        }
        if targets.contains(&nops) || need_next_label {
            // a p-code branch to inst_next: the next instruction's label is emitted by the caller,
            // but when this instruction is the last one of a run it must still exist
        }
        let _ = is_strex;
    }
}

fn is_last_flow(ins: &Instr, o: &Op) -> bool {
    // an unconditional BRANCH/BRANCHIND/RETURN as the last op ends the instruction's fallthrough
    std::ptr::eq(ins.ops.last().unwrap(), o)
}

fn rel_target(k: usize, v: &Vn) -> usize {
    let rel = match v.size {
        1 => v.off as u8 as i8 as i64,
        2 => v.off as u16 as i16 as i64,
        4 => v.off as u32 as i32 as i64,
        _ => v.off as i64,
    };
    (k as i64 + rel) as usize
}

fn cty_store(size: u8) -> &'static str {
    cty(size)
}
fn odd_mask_suffix(size: u8) -> String {
    if odd(size) {
        format!(" /*{}B*/", size)
    } else {
        String::new()
    }
}
fn sx(e: String, size: u8) -> String {
    if odd(size) {
        let b = bits(size);
        format!("((s64)((u64)({e}) << {}) >> {})", 64 - b, 64 - b)
    } else {
        format!("(({}){})", sty(size), e)
    }
}
fn widen(e: String, osz: u8) -> String {
    format!("(({}){})", cty(osz), e)
}
fn conv(e: String, isz: u8, osz: u8) -> String {
    if isz == osz { e } else { format!("(({}){})", cty(osz), e) }
}
fn fl(e: String, size: u8) -> String {
    match size { 2 => format!("vr_h2f((u16)({e}))"), 4 => format!("F32({e})"), _ => format!("F64({e})") }
}
fn fl_d(e: String, size: u8) -> String {
    match size { 2 => format!("(double)vr_h2f((u16)({e}))"), 4 => format!("(double)F32({e})"), _ => format!("F64({e})") }
}
fn unfl(e: String, osz: u8) -> String {
    match osz { 2 => format!("vr_f2h({e})"), 4 => format!("U32F({e})"), _ => format!("U64F({e})") }
}
