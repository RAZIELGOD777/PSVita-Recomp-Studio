.syntax unified
.arm
.fpu neon-fp16
vadd.f32 q0, q1, q2
vsub.f32 q0, q1, q2
vmul.f32 q0, q1, q2
vmin.f32 q0, q1, q2
vmax.f32 q0, q1, q2
vabd.f32 q0, q1, q2
vcgt.f32 q0, q1, q2
vcge.f32 q0, q1, q2
vceq.f32 q0, q1, q2
vceq.f32 q0, q1, #0
vmla.f32 q0, q1, q2
vmls.f32 q0, q1, q2
vmla.f32 q0, q1, d4[1]
vmls.f32 d0, d2, d5[0]
vneg.f32 q0, q1
vabs.f32 q0, q1
vneg.s16 q0, q1
vneg.s8 d0, d2
vpadd.f32 d0, d2, d3
vpmin.f32 d0, d2, d3
vpmax.f32 d0, d2, d3
vbsl q0, q1, q2
vbit q0, q1, q2
vbif q0, q1, q2
vmovl.s16 q0, d2
vmovl.u8 q0, d2
vmovl.s32 q0, d3
vmul.i16 q0, q1, q2
vmul.i32 d0, d2, d4
vmull.s16 q0, d2, d4
vmull.u32 q0, d2, d4
vmull.u8 q0, d2, d4
vmul.i32 q0, q1, d4[1]
vmul.i16 q0, q1, d4[3]
vcvt.f32.s32 q0, q1
vcvt.f32.u32 q0, q1
vcvt.s32.f32 q0, q1
vcvt.u32.f32 q0, q1
vcvt.f32.s32 q0, q1, #8
vcvt.u32.f32 q0, q1, #4
vrecpe.f32 q0, q1
vrsqrte.f32 q0, q1
vrecps.f32 q0, q1, q2
vrsqrts.f32 q0, q1, q2
vsli.32 q0, q1, #5
vsli.8 d0, d2, #3
vsri.16 q0, q1, #7
vsli.64 q0, q1, #9
vsri.64 d0, d2, #64
vsri.32 q0, q1, #32
vrev64.32 q0, q1
vrev32.16 q0, q1
vrev16.8 q0, q1
vrev64.8 d0, d2
vtrn.32 q0, q1
vtrn.16 d0, d2
vtrn.8 q0, q1
vceq.i32 q0, q1, q2
vceq.i8 q0, q1, #0
vceq.i16 d0, d2, d4
vcvt.f32.s32 s0, s4
vcvt.f32.u32 s0, s4
vcvt.s32.f32 s0, s4
vcvt.u32.f32 s0, s4
vcvtr.s32.f32 s0, s4
vcvtr.u32.f32 s0, s4
vcvt.s32.f64 s0, d2
vcvt.f64.s32 d0, s4
vadd.f32 s0, s4, s8
vsub.f64 d0, d2, d4
vmul.f32 s0, s4, s8
vdiv.f32 s0, s4, s8
vdiv.f64 d0, d2, d4
vsqrt.f32 s0, s4
vsqrt.f64 d0, d2
vmla.f32 s0, s4, s8
vmls.f32 s0, s4, s8
vnmla.f32 s0, s4, s8
vnmls.f32 s0, s4, s8
vnmul.f32 s0, s4, s8
vneg.f32 s0, s4
vabs.f64 d0, d2
vcvt.f64.f32 d0, s4
vcvt.f32.f64 s0, d2
vcvt.s32.f32 s0, s0, #16
vcvt.f32.u32 s0, s0, #8
vcvt.f32.s32 q0, q1, #8
vcvt.u32.f32 q0, q1, #4
vcvt.s32.f32 d0, d2, #31
vmla.i32 q0, q1, d4[1]
vmls.i16 d0, d2, d5[2]
vmull.s16 q0, d2, d4[2]
vmull.u32 q0, d2, d5[1]
vmul.f32 q0, q1, d4[1]
vmov.f32 s0, #1.5
vmov s0, r1
vmov r0, s5
vmov r0, r1, d3
vmov d0, r2, r3
vdup.32 q0, d3[1]
vdup.16 q0, r2
vext.8 q0, q1, q2, #5
vzip.16 q0, q1
vuzp.32 q0, q1
vshr.u16 q0, q1, #3
vshr.s32 q0, q1, #31
vshl.i32 q0, q1, #7
vshl.s32 q0, q1, q2
vqmovn.s32 d0, q1
vmovn.i32 d0, q1
vadd.i32 q0, q1, q2
vsub.i16 q0, q1, q2
vand q0, q1, q2
veor q0, q1, q2
vorr q0, q1, q2
vbic q0, q1, q2
vmvn q0, q1
vmax.s32 q0, q1, q2
vmin.u16 q0, q1, q2
vabs.s32 q0, q1
vcgt.s32 q0, q1, q2
vtst.32 q0, q1, q2
vpadd.i32 d0, d2, d4
vpaddl.u16 q0, q1
vcnt.8 q0, q1
vclz.i32 q0, q1
vqadd.s16 q0, q1, q2
vqsub.u8 q0, q1, q2
vrshr.s32 q0, q1, #4
vqdmulh.s16 q0, q1, q2
vswp d0, d2
vcmp.f32 s4, s8 ; vmrs APSR_nzcv, fpscr
vcmpe.f32 s4, #0 ; vmrs APSR_nzcv, fpscr
vcmp.f64 d2, d4 ; vmrs APSR_nzcv, fpscr
vmlal.s16 q0, d2, d4
vmlsl.u32 q0, d2, d4
vmlal.u16 q0, d2, d5[3]
vmla.i16 q0, q1, q2
vmls.i32 d0, d2, d4
vmov.f32 d1, #4.0
vmov.f32 q0, #-1.25
vmov.i32 q0, #0x4000
vmov.i8 d0, #0x7f
vmov.i16 q0, #0x1200
vmvn.i32 q0, #0xff
vmov.i64 d0, #0xff00ff0000ff00ff
vorr.i32 q0, #0x5000
vbic.i16 d0, #0x3
vadd.i8 d0, d2, d4
vsub.i64 q0, q1, q2
vqadd.u8 q0, q1, q2
vqsub.s32 d0, d2, d4
vaddl.s16 q0, d2, d4
vaddw.u8 q0, q1, d4
vsubl.u32 q0, d2, d4
vhadd.s16 q0, q1, q2
vrhadd.u8 d0, d2, d4
vabd.s16 q0, q1, q2
vmax.u8 d0, d2, d4
vmin.s16 q0, q1, q2
vcge.u32 q0, q1, q2
vcgt.u8 d0, d2, d4
vcge.s16 q0, q1, #0
vcle.s32 q0, q1, #0
vclt.s8 d0, d2, #0
vcgt.s16 d0, d2, #0
vabs.s8 d0, d2
vclz.i16 d0, d2
vcnt.8 d0, d2
vqmovn.u32 d0, q1
vqmovun.s16 d0, q1
vmovn.i64 d0, q1
vpaddl.s8 d0, d2
vpadal.u16 q0, q1
vpadd.i16 d0, d2, d4
vshr.u64 q0, q1, #64
vshr.s8 d0, d2, #8
vsra.u32 q0, q1, #9
vrshr.u16 q0, q1, #16
vrsra.s32 d0, d2, #3
vshl.i64 q0, q1, #63
vqshl.u16 q0, q1, #5
vqshl.s8 d0, d2, #3
vqshlu.s32 q0, q1, #4
vshl.u16 q0, q1, q2
vqshl.s32 q0, q1, q2
vrshl.s16 d0, d2, d4
vtst.8 d0, d2, d4
vzip.8 d0, d2
vuzp.16 q0, q1
vzip.32 d0, d2
bfi r0, r1, #3, #9
bfi r0, r1, #0, #32
bfc r0, #4, #12
ubfx r0, r1, #5, #11
sbfx r0, r1, #7, #9
rsb r0, r1, #0
rsbs r0, r1, r2
adds r0, r1, r2
subs r0, r1, r2
adcs r0, r1, r2
sbcs r0, r1, r2
lsrs r0, r1, #31
lsrs r0, r1, r2
asrs r0, r1, r2
lsls r0, r1, r2
rors r0, r1, r2
movs r0, r1, lsl #1
cmp r0, r1 ; blt 1f ; movs r2, #1 ; 1:
cmp r0, r1 ; bge 1f ; movs r2, #1 ; 1:
cmp r0, r1 ; bls 1f ; movs r2, #1 ; 1:
cmp r0, r1 ; bhs 1f ; movs r2, #1 ; 1:
cmp r0, r1 ; bgt 1f ; movs r2, #1 ; 1:
cmn r0, r1 ; bvs 1f ; movs r2, #1 ; 1:
mul r0, r1, r2
mla r0, r1, r2, r3
mls r0, r1, r2, r3
umull r0, r1, r2, r3
smull r0, r1, r2, r3
umlal r0, r1, r2, r3
smlal r0, r1, r2, r3
clz r0, r1
rbit r0, r1
rev r0, r1
rev16 r0, r1
revsh r0, r1
uxtb r0, r1
sxth r0, r1, ror #8
uxtab r0, r1, r2
usat r0, #8, r1
ssat r0, #12, r1, asr #3
qadd r0, r1, r2
sel r0, r1, r2
uadd8 r0, r1, r2
smulbb r0, r1, r2
smlabb r0, r1, r2, r3
smulwb r0, r1, r2
smmul r0, r1, r2
ldrsb r0, [r4, r5]
ldrsh r0, [r4, #6]
ldrsb.w r0, [r4, #-3]
ldrsh.w r0, [r4, #-5]
ldrh r0, [r4, #3]
strh r1, [r4, #2]
strb r1, [r4, r5]
strd r0, r1, [r4, #8]
ldrd r0, r1, [r4, #-8]
strd r2, r3, [r4, #8]!
ldr r0, [r4, r5, lsl #2]
str r1, [r4], #4
ldm r4!, {r0, r1, r2}
stmdb r4!, {r0, r1, r2, r3}
push {r4, r5} ; pop {r6, r7}
ldrb r0, [r4, #1]!
ldrex r0, [r4] ; strex r1, r2, [r4]
vldr d0, [r4, #8]
vstr s3, [r4, #4]
vld1.32 {d0, d1}, [r4]
vst1.8 {d2}, [r4]!
vld1.32 {d0[1]}, [r4]
vld2.16 {d0, d1}, [r4]
vst4.8 {d0, d1, d2, d3}, [r4]
vldmia r4!, {d0-d3}
vpush {d8, d9} ; vpop {d10, d11}
vld4.8 {d0, d1, d2, d3}, [r4]
vld4.16 {d4, d5, d6, d7}, [r4]
vst4.16 {d4, d5, d6, d7}, [r4]
vst4.32 {d1, d3, d5, d7}, [r4]
vld3.8 {d0, d1, d2}, [r4]
vst3.16 {d0, d1, d2}, [r4]
vst3.32 {d5, d6, d7}, [r4]!
vst2.8 {d0, d1}, [r4]
vst2.32 {d6, d7}, [r4]
vld2.32 {d4, d6}, [r4]
vst1.32 {d0, d1, d2, d3}, [r4]
vld1.8 {d0, d1, d2}, [r4]
vst2.16 {d0[1], d1[1]}, [r4]
vld4.8 {d0[2], d1[2], d2[2], d3[2]}, [r4]
vld1.32 {d0[], d1[]}, [r4]
movw r0, #0x1234
movt r1, #0xbeef
movw lr, #0xffff
movt r12, #0x8000
vext.8 q0, q1, q2, #4
vext.8 q8, q1, q15, #8
vext.8 q3, q3, q3, #12
vext.8 q2, q9, q2, #15
vext.8 q1, q1, q4, #0
ldrexb r0, [r4] ; strexb r1, r2, [r4]
ldrexh r0, [r4] ; strexh r1, r2, [r4]
ldrexd r0, r1, [r4] ; strexd r6, r2, r3, [r4]
vcvtb.f16.f32 s3, s5
vcvtt.f16.f32 s3, s5
vcvtb.f32.f16 s3, s5
vcvtt.f32.f16 s3, s5
