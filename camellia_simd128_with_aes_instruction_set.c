/*
 * Copyright (C) 2020,2022-2023,2025 Jussi Kivilinna <jussi.kivilinna@iki.fi>
 *
 * SPDX-License-Identifier: MIT
 */

/*
 * SSE/AVX/NEON implementation of Camellia cipher, using AES-NI/ARMv8-CE for
 * sbox calculations. This implementation takes 16 input blocks and process
 * them in parallel. Vectorized key setup is also available at the end of
 * file.
 *
 * This work was originally presented in Master's Thesis,
 *   "Block Ciphers: Fast Implementations on x86-64 Architecture" (pages 42-50)
 *   http://urn.fi/URN:NBN:fi:oulu-201305311409
 */

#include <stdint.h>
#include "camellia_simd.h"

#if defined(__riscv) && (__riscv_v_min_vlen >= 128) && \
    (__riscv_v_intrinsic >= 11000) && (__riscv_zvkb >= 1000000) && \
    (__riscv_zvkned >= 1000000)

/**********************************************************************
  AT&T x86 asm to intrinsics conversion macros (RISCV RVA23+Zvkb+Zvkned)
 **********************************************************************/
#include <riscv_vector.h>

typedef vuint8m1_t __m128i;
typedef uint64_t __m128i_mem[2] __attribute__ ((aligned (16)));

#define cast_m128i_to_s8(a)     (__riscv_vreinterpret_v_u8m1_i8m1(a))
#define cast_m128i_to_u16(a)    (__riscv_vreinterpret_v_u8m1_u16m1(a))
#define cast_m128i_to_u32(a)    (__riscv_vreinterpret_v_u8m1_u32m1(a))
#define cast_m128i_to_u64(a)    (__riscv_vreinterpret_v_u8m1_u64m1(a))
#define cast_m128i_to_s64(a)    (__riscv_vreinterpret_v_u64m1_i64m1(cast_m128i_to_u64(a)))

#define cast_s8_to_m128i(a)     (__riscv_vreinterpret_v_i8m1_u8m1(a))
#define cast_u16_to_m128i(a)    (__riscv_vreinterpret_v_u16m1_u8m1(a))
#define cast_u32_to_m128i(a)    (__riscv_vreinterpret_v_u32m1_u8m1(a))
#define cast_u64_to_m128i(a)    (__riscv_vreinterpret_v_u64m1_u8m1(a))
#define cast_s64_to_m128i(a)    (cast_u64_to_m128i(__riscv_vreinterpret_v_i64m1_u64m1(a)))

#define vpand128(a, b, o)       (o = __riscv_vand_vv_u8m1((a), (b), 16))
#define vpandn128(a, b, o)      (o = __riscv_vandn_vv_u8m1((a), (b), 16))
#define vpxor128(a, b, o)       (o = __riscv_vxor_vv_u8m1((a), (b), 16))
#define vpor128(a, b, o)        (o = __riscv_vor_vv_u8m1((a), (b), 16))

#define vpsrlb128(s, a, o)      (o = __riscv_vsrl_vx_u8m1((a), (s), 16))
#define vpsllb128(s, a, o)      (o = __riscv_vsll_vx_u8m1((a), (s), 16))
#define vpsrlw128(s, a, o)      (o = cast_u16_to_m128i(__riscv_vsrl_vx_u16m1( \
					cast_m128i_to_u16(a), (s), 8)))
#define vpsllw128(s, a, o)      (o = cast_u16_to_m128i(__riscv_vsll_vx_u16m1( \
					cast_m128i_to_u16(a), (s), 8)))
#define vpsrld128(s, a, o)      (o = cast_u32_to_m128i(__riscv_vsrl_vx_u32m1( \
					cast_m128i_to_u32(a), (s), 4)))
#define vpslld128(s, a, o)      (o = cast_u32_to_m128i(__riscv_vsll_vx_u32m1( \
					cast_m128i_to_u32(a), (s), 4)))
#define vpsrlq128(s, a, o)      (o = cast_u64_to_m128i(__riscv_vsrl_vx_u64m1( \
					cast_m128i_to_u64(a), (s), 2)))
#define vpsllq128(s, a, o)      (o = cast_u64_to_m128i(__riscv_vsll_vx_u64m1( \
					cast_m128i_to_u64(a), (s), 2)))
#define vpsrldq128(s, a, o)     ({ vuint8m1_t __z = zero8_128(); \
				   unsigned int __s = (s); \
				   o = (__s >= 16) ? __z : \
				       __riscv_vslidedown_vx_u8m1_tu(__z, (a), __s, 16 - __s); })
#define vpslldq128(s, a, o)     ({ vuint8m1_t __tmp = __riscv_vmv_v_x_u8m1(0, 16); \
				   o = __riscv_vslideup_vx_u8m1(__tmp, (a), (s), 16); })

#define if_vpsrlb128(...)       __VA_ARGS__
#define if_not_vpsrlb128(...)   /*_*/
#define vpsrl_byte_128(s, a, o) vpsrlb128(s, a, o)
#define vpsll_byte_128(s, a, o) vpsllb128(s, a, o)

#define if_vprolb128(...)       __VA_ARGS__
#define if_not_vprolb128(...)   /*_*/

/* GCC & clang is missing __riscv_vrol_vx_u8m1 */
static inline __attribute__((always_inline)) vuint8m1_t
vrol_vx_u8m1(vuint8m1_t a, int s, unsigned int vl)
{
  vuint8m1_t o;
  __asm__ (
    "vsetvli zero,%3,e8,m1,ta,ma;\n\t"
    "vrol.vx %0,%1,%2;\n\t"
    : "=vr" (o)
    : "vr" (a), "r" (s), "r" (vl)
    : "vl", "vtype"
  );
  return o;
}

#define vprolb128(s, a, o, tmp) (o = vrol_vx_u8m1((a), (s), 16))

#define vpaddb128(a, b, o)      (o = __riscv_vadd_vv_u8m1((a), (b), 16))

#define vpshufb128(m8, a, o)    (o = __riscv_vrgather_vv_u8m1((a), (m8), 16))
#define vpshufd128(m32, a, o)   ({ static const __m128i_mem __tmp1 = PSHUFD_MASK_TO_PSHUFB_MASK(m32); \
				   __m128i __tmp2; \
				   vmovdqa128_memld(&__tmp1, __tmp2); \
				   vpshufb128(__tmp2, a, o); })

#define vpshufd128_0x4e(a, o)   vpshufd128(0x4e, a, o)
#define vpshufd128_0x1b(a, o)   vpshufd128(0x1b, a, o)

static const uint16_t vpunpckhdq128_idx_data[4] __attribute__ ((aligned (16))) =
{
  2, 2, 3, 3
};
static const uint16_t vpunpckldq128_idx_data[4] __attribute__ ((aligned (16))) =
{
  0, 0, 1, 1
};

#define vpunpckXdq128(i, a, b, o) ({ \
				  vuint16mf2_t __idx = __riscv_vle16_v_u16mf2(i, 4); \
				  vuint8m1_t __tmp_mask = __riscv_vmv_s_x_u8m1(0b1010, 4); \
				  vuint32m1_t __vb = cast_m128i_to_u32(b); \
				  vuint32m1_t __res = __riscv_vrgatherei16_vv_u32m1(\
						    __vb, __idx, 4); \
				  vbool32_t __mask = __riscv_vreinterpret_v_u8m1_b32(__tmp_mask); \
				  vuint32m1_t __va = cast_m128i_to_u32(a); \
				  __res = __riscv_vrgatherei16_vv_u32m1_tumu(\
						    __mask, __res, __va, __idx, 4); \
				  o = cast_u32_to_m128i(__res); })

#define vpunpckldq128(a, b, o)  vpunpckXdq128(vpunpckldq128_idx_data, a, b, o)
#define vpunpckhdq128(a, b, o)  vpunpckXdq128(vpunpckhdq128_idx_data, a, b, o)

#define vpunpckhqdq128(a, b, o) ({ __m128i __tmp = __riscv_vslidedown_vx_u8m1(b, 8, 16); \
                                   o = __riscv_vmv_v_v_u8m1_tu(a, __tmp, 8); })
#define vpunpcklqdq128(a, b, o) (o = __riscv_vslideup_vx_u8m1_tu(b, a, 8, 16))

#define vmovdqa128(a, o)        (o = (a))

#define zero8_128()             __riscv_vmv_v_x_u8m1(0, 16)
#define zero32_128()            __riscv_vmv_v_x_u32m1(0, 4)
#define zero64_128()            __riscv_vmv_v_x_u64m1(0, 2)

#define zero128(o)              (o = zero8_128())

#define vmovd128(a, o)          (o = cast_u32_to_m128i(__riscv_vmv_v_x_u32m1_tu( \
					  zero32_128(), (a), 1)))
#define vmovq128(a, o)          (o = cast_u64_to_m128i(__riscv_vmv_v_x_u64m1_tu( \
					  zero64_128(), (a), 1)))

#define vmovd128_amemld(z, a, o) (o = cast_u32_to_m128i(__riscv_vle32_v_u32m1_tu( \
					  zero32_128(), (const uint32_t *)(a) + z, 1)))
#define vmovq128_amemld(a, o)    (o = cast_u64_to_m128i(__riscv_vle64_v_u64m1_tu( \
					  zero64_128(), (const void *)(a), 1)))

/* Following operations assume 16-byte aligned memory */
#define vmovdqa128_memld(a, o)  (o = __riscv_vle8_v_u8m1((const void *)(a), 16))
#define vmovdqa128_memst(a, o)  (__riscv_vse8_v_u8m1((void *)(o), (a), 16))
#define vpshufb128_amemld(m, a, o)  ({ __m128i tmpm; \
				      vmovdqa128_memld(m, tmpm); \
				      vpshufb128(tmpm, a, o); })
#define vpand128_amemld(m, a, o)    ({ __m128i tmpm; \
				      vmovdqa128_memld(m, tmpm); \
				      vpand128(tmpm, a, o); })
#define vpxor128_amemld(m, a, o)    ({ __m128i tmpm; \
				      vmovdqa128_memld(m, tmpm); \
				      vpxor128(tmpm, a, o); })
#define vpor128_amemld(m, a, o)     ({ __m128i tmpm; \
				      vmovdqa128_memld(m, tmpm); \
				      vpor128(tmpm, a, o); })

/* Following operations may have unaligned memory input */
#define vmovdqu128_memld(a, o)  (o = __riscv_vle8_v_u8m1((const void *)(a), 16))
#define vpxor128_memld(a, b, o) ({ __m128i tmpa; \
				   vmovdqu128_memld(a, tmpa); \
				   vpxor128(tmpa, b, o); })
#define vmovq128_memld(a, o)    (o = __riscv_vle8_v_u8m1_tu( \
					  zero8_128(), (const void *)(a), 8))

/* Following operations may have unaligned memory output */
#define vmovdqu128_memst(a, o)  (__riscv_vse8_v_u8m1((void *)(o), (a), 16))
#define vmovq128_memst(a, o)    (__riscv_vse8_v_u8m1((void *)(o), (a), 8))

/* Zvkned AES encrypt last round => ShiftRows + SubBytes + XOR round key  */
#define vaesenclast128(a, b, o) (o = cast_u32_to_m128i(__riscv_vaesef_vs_u32m1_u32m1( \
					cast_m128i_to_u32(b), cast_m128i_to_u32(a), 4)))

/* Macros for exposing SubBytes from Zvkned instruction set. */
#define aes_subbytes_and_shuf_and_xor(zero, a, o) \
        vaesenclast128(zero, a, o)
#define aes_load_inv_shufmask(shufmask_reg) \
	load_frequent_const(inv_shift_row, shufmask_reg)
#define aes_inv_shuf(shufmask_reg, a, o) \
	vpshufb128(shufmask_reg, a, o)
#define if_aes_subbytes(...) /*_*/
#define if_not_aes_subbytes(...) __VA_ARGS__

#define memory_barrier_with_vec(a) __asm__("" : "+vr"(a) :: "memory")

#endif /* __riscv */

#if defined(__powerpc__) && defined(__VSX__) && defined(__CRYPTO__) && \
    (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)

/**********************************************************************
  AT&T x86 asm to intrinsics conversion macros (PowerPC VSX+crypto)
 **********************************************************************/
#include <altivec.h>

typedef vector signed char int8x16_t;
typedef vector unsigned char uint8x16_t;
typedef vector unsigned short uint16x8_t;
typedef vector unsigned int uint32x4_t;
typedef vector unsigned long long uint64x2_t;
typedef uint64x2_t __m128i;
typedef __m128i __m128i_mem;

#define vec_bswap(a)            ((__m128i)vec_reve((uint8x16_t)a))

#define vpand128(a, b, o)       (o = vec_and(b, a))
#define vpandn128(a, b, o)      (o = vec_andc(a, b))
#define vpxor128(a, b, o)       (o = vec_xor(b, a))
#define vpor128(a, b, o)        (o = vec_or(b, a))

#define vpsrlb128(s, a, o)      ({ o = (__m128i)((uint8x16_t)a >> s); })
#define vpsllb128(s, a, o)      ({ o = (__m128i)((uint8x16_t)a << s); })
#define vpsrlw128(s, a, o)      ({ o = (__m128i)((uint16x8_t)a >> s); })
#define vpsllw128(s, a, o)      ({ o = (__m128i)((uint16x8_t)a << s); })
#define vpsrld128(s, a, o)      ({ o = (__m128i)((uint32x4_t)a >> s); })
#define vpslld128(s, a, o)      ({ o = (__m128i)((uint32x4_t)a << s); })
#define vpsrlq128(s, a, o)      ({ o = (__m128i)((uint64x2_t)a >> s); })
#define vpsllq128(s, a, o)      ({ o = (__m128i)((uint64x2_t)a << s); })
#define vpsrldq128(s, a, o)     ({ uint64x2_t __tmp = { 0, 0 }; \
				  o = (__m128i)vec_sld((uint8x16_t)__tmp, \
						       (uint8x16_t)a, (16 - (s)) & 15);})
#define vpslldq128(s, a, o)     ({ uint64x2_t __tmp = { 0, 0 }; \
				  o = (__m128i)vec_sld((uint8x16_t)a, \
						       (uint8x16_t)__tmp, (s) & 15);})

#define if_vpsrlb128(...)       __VA_ARGS__
#define if_not_vpsrlb128(...)   /*_*/
#define vpsrl_byte_128(s, a, o) vpsrlb128(s, a, o)
#define vpsll_byte_128(s, a, o) vpsllb128(s, a, o)

#define if_vprolb128(...)       __VA_ARGS__
#define if_not_vprolb128(...)   /*_*/
#define vprolb128(s, a, o, tmp) ({ vpsllb128((s), a, tmp); \
				   vpsrlb128((8-(s)), a, o); \
				   vpxor128(tmp, o, o); })

#define vpaddb128(a, b, o)      (o = (__m128i)vec_add((uint8x16_t)b, (uint8x16_t)a))

#define vpcmpgtb128(a, b, o)    (o = (__m128i)vec_cmpgt((int8x16_t)b, (int8x16_t)a))
#define vpabsb128(a, o)         (o = (__m128i)vec_abs((int8x16_t)a))

#define vpshufd128_0x4e(a, o)   (o = (__m128i)vec_reve((uint64x2_t)a))
#define vpshufd128_0x1b(a, o)   (o = (__m128i)vec_reve((uint32x4_t)a))

#define vpshufb128(m, a, o) \
	({ uint64x2_t __tmpz = { 0, 0 }; \
	   o = (__m128i)vec_perm((uint8x16_t)a, (uint8x16_t)__tmpz, (uint8x16_t)m); })

#define vpunpckhdq128(a, b, o)  (o = (__m128i)vec_mergel((uint32x4_t)b, (uint32x4_t)a))
#define vpunpckldq128(a, b, o)  (o = (__m128i)vec_mergeh((uint32x4_t)b, (uint32x4_t)a))
#define vpunpckhqdq128(a, b, o) (o = (__m128i)vec_mergel((uint64x2_t)b, (uint64x2_t)a))
#define vpunpcklqdq128(a, b, o) (o = (__m128i)vec_mergeh((uint64x2_t)b, (uint64x2_t)a))

#define vmovdqa128(a, o)        (o = a)
#define vmovd128(a, o)          ({ uint32x4_t __tmp = { (a), 0, 0, 0 }; \
				   o = (__m128i)(__tmp); })
#define vmovq128(a, o)          ({ uint64x2_t __tmp = { (a), 0 }; \
				   o = (__m128i)(__tmp); })

#define zero128(o)              vmovq128(0, o)

#define vmovd128_amemld(z, a, o) ({ \
				   const uint32_t *__tmp_ptr = (const void *)(a); \
				   uint32x4_t __tmp = { __tmp_ptr[z], 0, 0, 0 }; \
				   o = (__m128i)(__tmp); })
#define vmovq128_amemld(a, o)   ({ uint64x2_t __tmp = { *(const uint64_t *)(a), 0 }; \
				   o = (__m128i)(__tmp); })

/* Following operations assume 16-byte aligned memory */
#define vmovdqa128_memld(a, o)  (o = *(const __m128i *)(a))
#define vmovdqa128_memst(a, o)  (*(__m128i *)(o) = (a))
#define vpshufb128_amemld(m, a, o) vpshufb128(*(const __m128i *)(m), a, o)
#define vpand128_amemld(m, a, o)   vpand128(*(const __m128i *)(m), a, o)
#define vpxor128_amemld(m, a, o)   vpxor128(*(const __m128i *)(m), a, o)
#define vpor128_amemld(m, a, o)    vpor128(*(const __m128i *)(m), a, o)

/* Following operations may have unaligned memory input */
#define vmovdqu128_memld(a, o)  (o = (__m128i)vec_xl(0, (const uint8_t *)(a)))
#define vpxor128_memld(a, b, o) vpxor128(b, (__m128i)vec_xl(0, (const uint8_t *)(a)), o)
#define vmovq128_memld(a, o)    ({ uint64x2_t __tmp = { *(const uint64_unaligned_t *)(a), 0 }; \
				   o = (__m128i)(__tmp); })

/* Following operations may have unaligned memory output */
#define vmovdqu128_memst(a, o)  vec_xst((uint8x16_t)(a), 0, (uint8_t *)(o))
#define vmovq128_memst(a, o)    (((uint64_unaligned_t *)(o))[0] = ((__m128i)(a))[0])

/* PowerPC AES encrypt last round => ShiftRows + SubBytes + XOR round key  */
static const uint8x16_t shift_row __attribute((unused)) =
  { 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11 };
#define vaesenclast128(a, b, o) \
	({ uint64x2_t __tmp = (__m128i)vec_sbox_be((uint8x16_t)(b)); \
	   vpshufb128(shift_row, __tmp, __tmp); \
	   vpxor128(a, __tmp, o); })

/* Macros for exposing SubBytes from PowerPC crypto instructions. */
#define aes_subbytes(a, o) \
	(o = (__m128i)vec_sbox_be((uint8x16_t)(a)))
#define aes_subbytes_and_shuf_and_xor(zero, a, o) \
        vaesenclast128((zero), (a), (o))
/*#define aes_load_inv_shufmask(shufmask_reg) \
	load_frequent_const(inv_shift_row, (shufmask_reg))*/
#define aes_inv_shuf(shufmask_reg, a, o) \
	vpshufb128(shufmask_reg, (a), (o))
#define if_aes_subbytes(...) __VA_ARGS__
#define if_not_aes_subbytes(...) /*_*/

#define memory_barrier_with_vec(a) __asm__("" : "+wa"(a) :: "memory")

#endif /* __powerpc__ */

#ifdef __ARM_NEON

/**********************************************************************
  AT&T x86 asm to intrinsics conversion macros (ARMv8-CE)
 **********************************************************************/
#include <arm_neon.h>

typedef uint64x2_t __m128i;
typedef __m128i __m128i_mem;

#define vpand128(a, b, o)       (o = vandq_u64(b, a))
#define vpandn128(a, b, o)      (o = vbicq_u64(a, b))
#define vpxor128(a, b, o)       (o = veorq_u64(b, a))
#define vpor128(a, b, o)        (o = vorrq_u64(b, a))

#define vpsrlb128(s, a, o)      (o = (__m128i)vshrq_n_u8((uint8x16_t)a, s))
#define vpsllb128(s, a, o)      (o = (__m128i)vshlq_n_u8((uint8x16_t)a, s))
#define vpsrlw128(s, a, o)      (o = (__m128i)vshrq_n_u16((uint16x8_t)a, s))
#define vpsllw128(s, a, o)      (o = (__m128i)vshlq_n_u16((uint16x8_t)a, s))
#define vpsrld128(s, a, o)      (o = (__m128i)vshrq_n_u32((uint32x4_t)a, s))
#define vpslld128(s, a, o)      (o = (__m128i)vshlq_n_u32((uint32x4_t)a, s))
#define vpsrlq128(s, a, o)      (o = (__m128i)vshrq_n_u64(a, s))
#define vpsllq128(s, a, o)      (o = (__m128i)vshlq_n_u64(a, s))
#define vpsrldq128(s, a, o)     ({ uint64x2_t __tmp = { 0, 0 }; \
				o = (__m128i)vextq_u8((uint8x16_t)a, \
						      (uint8x16_t)__tmp, (s) & 15);})
#define vpslldq128(s, a, o)     ({ uint64x2_t __tmp = { 0, 0 }; \
				o = (__m128i)vextq_u8((uint8x16_t)__tmp, \
						      (uint8x16_t)a, (16 - (s)) & 15);})

#define if_vpsrlb128(...)       __VA_ARGS__
#define if_not_vpsrlb128(...)   /*_*/
#define vpsrl_byte_128(s, a, o) vpsrlb128(s, a, o)
#define vpsll_byte_128(s, a, o) vpsllb128(s, a, o)

#define if_vprolb128(...)       __VA_ARGS__
#define if_not_vprolb128(...)   /*_*/
#define vprolb128(s, a, o, t)   ({ t = (__m128i)vshlq_n_u8((uint8x16_t)a, s); \
				   o = (__m128i)vsriq_n_u8((uint8x16_t)t, \
							   (uint8x16_t)a, \
							   8-(s)); })

#define vpaddb128(a, b, o)      (o = (__m128i)vaddq_u8((uint8x16_t)b, (uint8x16_t)a))

#define vpcmpgtb128(a, b, o)    (o = (__m128i)vcgtq_s8((int8x16_t)b, (int8x16_t)a))
#define vpabsb128(a, o)         (o = (__m128i)vabsq_s8((int8x16_t)a))

#define vpshufd128_0x4e(a, o)   (o = (__m128i)vextq_u8((uint8x16_t)a, (uint8x16_t)a, 8))
#define vpshufd128_0x1b(a, o)   (o = (__m128i)vrev64q_u32((uint32x4_t)vextq_u8((uint8x16_t)a, (uint8x16_t)a, 8)))
#define vpshufb128(m, a, o)     (o = (__m128i)vqtbl1q_u8((uint8x16_t)a, (uint8x16_t)m))

#define vpunpckhdq128(a, b, o)  (o = (__m128i)vzip2q_u32((uint32x4_t)b, (uint32x4_t)a))
#define vpunpckldq128(a, b, o)  (o = (__m128i)vzip1q_u32((uint32x4_t)b, (uint32x4_t)a))
#define vpunpckhqdq128(a, b, o) (o = (__m128i)vzip2q_u64(b, a))
#define vpunpcklqdq128(a, b, o) (o = (__m128i)vzip1q_u64(b, a))

/* CE AES encrypt last round => ShiftRows + SubBytes + XOR round key  */
#define vaesenclast128(a, b, o) (o = (__m128i)vaeseq_u8((uint8x16_t)b, (uint8x16_t)a))

#define vmovdqa128(a, o)        (o = a)
#define vmovd128(a, o)          ({ uint32x4_t __tmp = { a, 0, 0, 0 }; o = (__m128i)__tmp; })
#define vmovq128(a, o)          ({ uint64x2_t __tmp = { a, 0 }; o = (__m128i)__tmp; })

#define zero128(o)              vmovq128(0, o)

#define vmovd128_amemld(z, a, o) ({ \
				   const uint32_t *__tmp_ptr = (const void *)(a); \
				   uint32x4_t __tmp = { __tmp_ptr[z], 0, 0, 0 }; \
				   o = (__m128i)(__tmp); })
#define vmovq128_amemld(a, o)   ({ uint64x1_t __tmp = vld1_u64((const uint64_t *)(a)); \
				   o = (__m128i)vcombine_u64(__tmp, vcreate_u64(0)); })

/* Following operations assume 16-byte aligned memory */
#define vmovdqa128_memld(a, o)  (o = (*(const __m128i *)(a)))
#define vmovdqa128_memst(a, o)  (*(__m128i *)(o) = (a))
#define vpshufb128_amemld(m, a, o)  vpshufb128(*(const __m128i *)(m), a, o)
#define vpand128_amemld(m, a, o)    vpand128(*(const __m128i *)(m), a, o)
#define vpxor128_amemld(m, a, o)    vpxor128(*(const __m128i *)(m), a, o)
#define vpor128_amemld(m, a, o)     vpor128(*(const __m128i *)(m), a, o)

/* Following operations may have unaligned memory input */
#define vmovdqu128_memld(a, o)  (o = (__m128i)vld1q_u8((const uint8_t *)(a)))
#define vpxor128_memld(a, b, o) vpxor128(b, (__m128i)vld1q_u8((const uint8_t *)(a)), o)
#define vmovq128_memld(a, o)    ({ uint8x8_t __tmp = vld1_u8((const uint8_t *)(a)); \
				   o = (__m128i)vcombine_u8(__tmp, vcreate_u8(0)); })

/* Following operations may have unaligned memory output */
#define vmovdqu128_memst(a, o)  vst1q_u8((uint8_t *)(o), (uint8x16_t)a)
#define vmovq128_memst(a, o)    (((uint64_unaligned_t *)(o))[0] = (a)[0])

/* Macros for exposing SubBytes from Crypto-Extension instruction set. */
#define aes_subbytes_and_shuf_and_xor(zero, a, o) \
        vaesenclast128(zero, a, o)
#define aes_load_inv_shufmask(shufmask_reg) \
	load_frequent_const(inv_shift_row, shufmask_reg)
#define aes_inv_shuf(shufmask_reg, a, o) \
	vpshufb128(shufmask_reg, a, o)
#define if_aes_subbytes(...) /*_*/
#define if_not_aes_subbytes(...) __VA_ARGS__

#define memory_barrier_with_vec(a) __asm__("" : "+w"(a) :: "memory")

#endif /* __ARM_NEON */

#if defined(__x86_64__) || defined(__i386__)

/**********************************************************************
  AT&T x86 asm to intrinsics conversion macros
 **********************************************************************/
#include <x86intrin.h>

typedef __m128i __m128i_mem;

#define vpand128(a, b, o)       (o = _mm_and_si128(b, a))
#define vpandn128(a, b, o)      (o = _mm_andnot_si128(b, a))
#define vpxor128(a, b, o)       (o = _mm_xor_si128(b, a))
#define vpor128(a, b, o)        (o = _mm_or_si128(b, a))

#define vpsrlw128(s, a, o)      (o = _mm_srli_epi16(a, s))
#define vpsllw128(s, a, o)      (o = _mm_slli_epi16(a, s))
#define vpsrld128(s, a, o)      (o = _mm_srli_epi32(a, s))
#define vpslld128(s, a, o)      (o = _mm_slli_epi32(a, s))
#define vpsrlq128(s, a, o)      (o = _mm_srli_epi64(a, s))
#define vpsllq128(s, a, o)      (o = _mm_slli_epi64(a, s))
#define vpsrldq128(s, a, o)     (o = _mm_srli_si128(a, s))
#define vpslldq128(s, a, o)     (o = _mm_slli_si128(a, s))

#define if_vpsrlb128(...)       /*_*/
#define if_not_vpsrlb128(...)   __VA_ARGS__
#define vpsrl_byte_128(s, a, o) vpsrld128(s, a, o)
#define vpsll_byte_128(s, a, o) vpslld128(s, a, o)

#define if_vprolb128(...)       /*_*/
#define if_not_vprolb128(...)   __VA_ARGS__

#define vpaddb128(a, b, o)      (o = _mm_add_epi8(b, a))

#define vpcmpgtb128(a, b, o)    (o = _mm_cmpgt_epi8(b, a))
#define vpabsb128(a, o)         (o = _mm_abs_epi8(a))

#define vpshufd128_0x1b(a, o)   (o = _mm_shuffle_epi32(a, 0x1b))
#define vpshufd128_0x4e(a, o)   (o = _mm_shuffle_epi32(a, 0x4e))
#define vpshufb128(m, a, o)     (o = _mm_shuffle_epi8(a, m))

#define vpunpckhdq128(a, b, o)  (o = _mm_unpackhi_epi32(b, a))
#define vpunpckldq128(a, b, o)  (o = _mm_unpacklo_epi32(b, a))
#define vpunpckhqdq128(a, b, o) (o = _mm_unpackhi_epi64(b, a))
#define vpunpcklqdq128(a, b, o) (o = _mm_unpacklo_epi64(b, a))

/* AES-NI encrypt last round => ShiftRows + SubBytes + XOR round key  */
#define vaesenclast128(a, b, o) (o = _mm_aesenclast_si128(b, a))

#define vmovdqa128(a, o)        (o = a)
#define vmovd128(a, o)          (o = _mm_set_epi32(0, 0, 0, a))
#define vmovq128(a, o)          (o = _mm_set_epi64x(0, a))

#define zero128(o)              ({ __m128i __tmp = _mm_undefined_si128(); \
                                   vpxor128(__tmp, __tmp, o); })

#define vmovd128_amemld(z, a, o) ({ \
				   const uint32_t *__tmp_ptr = (const void *)(a); \
				   o = (__m128i)_mm_loadu_si32(__tmp_ptr + (z)); })
#define vmovq128_amemld(a, o)   (o = (__m128i)_mm_loadu_si64(a))

/* Following operations assume 16-byte aligned memory */
#define vmovdqa128_memld(a, o)  (o = (*(const __m128i *)(a)))
#define vmovdqa128_memst(a, o)  (*(__m128i *)(o) = (a))
#define vpshufb128_amemld(m, a, o)  vpshufb128(*(const __m128i *)(m), a, o)
#define vpand128_amemld(m, a, o)    vpand128(*(const __m128i *)(m), a, o)
#define vpxor128_amemld(m, a, o)    vpxor128(*(const __m128i *)(m), a, o)
#define vpor128_amemld(m, a, o)     vpor128(*(const __m128i *)(m), a, o)

/* Following operations may have unaligned memory input */
#define vmovdqu128_memld(a, o)  (o = _mm_loadu_si128((const __m128i *)(a)))
#define vpxor128_memld(a, b, o) \
	vpxor128(b, _mm_loadu_si128((const __m128i *)(a)), o)
#define vmovq128_memld(a, o)    vmovq128_amemld(a, o)

/* Following operations may have unaligned memory output */
#define vmovdqu128_memst(a, o)  _mm_storeu_si128((__m128i *)(o), a)
#define vmovq128_memst(a, o)    _mm_storel_epi64((__m128i *)(o), a)

/* Macros for exposing SubBytes from AES-NI instruction set. */
#define aes_subbytes_and_shuf_and_xor(zero, a, o) \
	vaesenclast128(zero, a, o)
#define aes_load_inv_shufmask(shufmask_reg) \
	load_frequent_const(inv_shift_row, shufmask_reg)
#define aes_inv_shuf(shufmask_reg, a, o) \
	vpshufb128(shufmask_reg, a, o)
#define if_aes_subbytes(...) /*_*/
#define if_not_aes_subbytes(...) __VA_ARGS__

#define memory_barrier_with_vec(a) __asm__("" : "+x"(a) :: "memory")

#endif /* defined(__x86_64__) || defined(__i386__) */

/**********************************************************************
  helper macros
 **********************************************************************/
#define split_nibbles(lo, hi_or_x, x, mask4bit) \
	vpand128(x, mask4bit, lo); \
	if_vpsrlb128(vpsrlb128(4, x, hi_or_x)); \
	if_not_vpsrlb128(vpandn128(x, mask4bit, hi_or_x)); \
	if_not_vpsrlb128(vpsrld128(4, hi_or_x, hi_or_x));

#define filter_8bit_nibbles(x, lo, hi_or_x, lo_t, hi_t, tmp_or_lo) \
	vpshufb128(lo, lo_t, tmp_or_lo); \
	vpshufb128(hi_or_x, hi_t, x); \
	vpxor128(tmp_or_lo, x, x);

#define filter_8bit(x, lo_t, hi_t, mask4bit, tmp0) \
	split_nibbles(tmp0, x, x, mask4bit); \
	filter_8bit_nibbles(x, tmp0, x, lo_t, hi_t, tmp0);

#define transpose_4x4(x0, x1, x2, x3, t1, t2) \
	vpunpckhdq128(x1, x0, t2); \
	vpunpckldq128(x1, x0, x0); \
	\
	vpunpckldq128(x3, x2, t1); \
	vpunpckhdq128(x3, x2, x2); \
	\
	vpunpckhqdq128(t1, x0, x1); \
	vpunpcklqdq128(t1, x0, x0); \
	\
	vpunpckhqdq128(x2, t2, x3); \
	vpunpcklqdq128(x2, t2, x2);

#define load_zero(o) zero128(o)

#define load_frequent_const(constant, o) vmovdqa128_memld(&constant ## _stack, o)

#define prepare_frequent_const(constant) ({ \
	__m128i __tmp; \
	vmovdqa128_memld(&(constant), __tmp); \
	memory_barrier_with_vec(__tmp); \
	vmovdqa128_memst(__tmp, &constant ## _stack); })

#define prepare_frequent_constants() \
	prepare_frequent_const(inv_shift_row); \
	prepare_frequent_const(pack_bswap); \
	prepare_frequent_const(shufb_16x16b); \
	prepare_frequent_const(mask_0f); \
	prepare_frequent_const(pre_tf_lo_s1); \
	prepare_frequent_const(pre_tf_hi_s1); \
	prepare_frequent_const(pre_tf_lo_s4); \
	prepare_frequent_const(pre_tf_hi_s4); \
	prepare_frequent_const(post_tf_lo_s1); \
	prepare_frequent_const(post_tf_hi_s1); \
	prepare_frequent_const(post_tf_lo_s3); \
	prepare_frequent_const(post_tf_hi_s3); \
	prepare_frequent_const(post_tf_lo_s2); \
	prepare_frequent_const(post_tf_hi_s2)

#define frequent_constants_declare \
	__m128i_mem inv_shift_row_stack; \
	__m128i_mem pack_bswap_stack; \
	__m128i_mem shufb_16x16b_stack; \
	__m128i_mem mask_0f_stack; \
	__m128i_mem pre_tf_lo_s1_stack; \
	__m128i_mem pre_tf_hi_s1_stack; \
	__m128i_mem pre_tf_lo_s4_stack; \
	__m128i_mem pre_tf_hi_s4_stack; \
	__m128i_mem post_tf_lo_s1_stack; \
	__m128i_mem post_tf_hi_s1_stack; \
	__m128i_mem post_tf_lo_s3_stack; \
	__m128i_mem post_tf_hi_s3_stack; \
	__m128i_mem post_tf_lo_s2_stack; \
	__m128i_mem post_tf_hi_s2_stack

/**********************************************************************
  16-way camellia macros
 **********************************************************************/

/*
 * IN:
 *   x0..x7: byte-sliced AB state
 *   mem_cd: register pointer storing CD state
 *   key: index for key material
 * OUT:
 *   x0..x7: new byte-sliced CD state
 */
#define roundsm16(x0, x1, x2, x3, x4, x5, x6, x7, t0, t1, t2, t3, t4, t5, t6, \
		  t7, mem_cd, key) \
	/* \
	 * S-function with AES subbytes \
	 */ \
	if_not_aes_subbytes(aes_load_inv_shufmask(t4);) \
	load_frequent_const(mask_0f, t7); \
	load_frequent_const(pre_tf_lo_s1, t0); \
	load_frequent_const(pre_tf_hi_s1, t1); \
	\
	/* AES inverse shift rows */ \
	if_not_aes_subbytes( \
	  aes_inv_shuf(t4, x0, x0); \
	  aes_inv_shuf(t4, x7, x7); \
	  aes_inv_shuf(t4, x1, x1); \
	  aes_inv_shuf(t4, x4, x4); \
	  aes_inv_shuf(t4, x2, x2); \
	  aes_inv_shuf(t4, x5, x5); \
	  aes_inv_shuf(t4, x3, x3); \
	  aes_inv_shuf(t4, x6, x6); \
	) \
	\
	/* prefilter sboxes 1, 2 and 3 */ \
	load_frequent_const(pre_tf_lo_s4, t2); \
	load_frequent_const(pre_tf_hi_s4, t3); \
	filter_8bit(x0, t0, t1, t7, t6); \
	filter_8bit(x7, t0, t1, t7, t6); \
	filter_8bit(x1, t0, t1, t7, t6); \
	filter_8bit(x4, t0, t1, t7, t6); \
	filter_8bit(x2, t0, t1, t7, t6); \
	filter_8bit(x5, t0, t1, t7, t6); \
	\
	/* prefilter sbox 4 */ \
	if_not_aes_subbytes(load_zero(t4);) \
	filter_8bit(x3, t2, t3, t7, t6); \
	filter_8bit(x6, t2, t3, t7, t6); \
	\
	/* AES subbytes + AES shift rows */ \
	load_frequent_const(post_tf_lo_s1, t0); \
	load_frequent_const(post_tf_hi_s1, t1); \
	if_not_aes_subbytes( \
	  aes_subbytes_and_shuf_and_xor(t4, x0, x0); \
	  aes_subbytes_and_shuf_and_xor(t4, x7, x7); \
	  aes_subbytes_and_shuf_and_xor(t4, x1, x1); \
	  aes_subbytes_and_shuf_and_xor(t4, x4, x4); \
	  aes_subbytes_and_shuf_and_xor(t4, x2, x2); \
	  aes_subbytes_and_shuf_and_xor(t4, x5, x5); \
	  aes_subbytes_and_shuf_and_xor(t4, x3, x3); \
	  aes_subbytes_and_shuf_and_xor(t4, x6, x6); \
	) \
	if_aes_subbytes( \
	  aes_subbytes(x0, x0); \
	  aes_subbytes(x7, x7); \
	  aes_subbytes(x1, x1); \
	  aes_subbytes(x4, x4); \
	  aes_subbytes(x2, x2); \
	  aes_subbytes(x5, x5); \
	  aes_subbytes(x3, x3); \
	  aes_subbytes(x6, x6); \
	) \
	\
	/* postfilter sboxes 1 and 4 */ \
	load_frequent_const(post_tf_lo_s3, t2); \
	load_frequent_const(post_tf_hi_s3, t3); \
	filter_8bit(x0, t0, t1, t7, t6); \
	filter_8bit(x7, t0, t1, t7, t6); \
	filter_8bit(x3, t0, t1, t7, t6); \
	filter_8bit(x6, t0, t1, t7, t6); \
	\
	/* postfilter sbox 3 */ \
	load_frequent_const(post_tf_lo_s2, t4); \
	load_frequent_const(post_tf_hi_s2, t5); \
	filter_8bit(x2, t2, t3, t7, t6); \
	filter_8bit(x5, t2, t3, t7, t6); \
	\
	vmovq128_amemld(&(key), t0); \
	\
	/* postfilter sbox 2 */ \
	filter_8bit(x1, t4, t5, t7, t2); \
	filter_8bit(x4, t4, t5, t7, t2); \
	\
	/* P-function */ \
	vpxor128(x5, x0, x0); \
	vpxor128(x6, x1, x1); \
	vpxor128(x7, x2, x2); \
	vpxor128(x4, x3, x3); \
	\
	vpxor128(x2, x4, x4); \
	vpxor128(x3, x5, x5); \
	vpxor128(x0, x6, x6); \
	vpxor128(x1, x7, x7); \
	\
	vpxor128(x7, x0, x0); \
	vpxor128(x4, x1, x1); \
	vpxor128(x5, x2, x2); \
	vpxor128(x6, x3, x3); \
	\
	vpxor128(x3, x4, x4); \
	vpxor128(x0, x5, x5); \
	vpxor128(x1, x6, x6); \
	vpxor128(x2, x7, x7); /* note: high and low parts swapped */ \
	\
	/* Add key material and result to CD (x becomes new CD) */ \
	\
	vpshufb128_amemld(&bcast[7], t0, t7); \
	vpshufb128_amemld(&bcast[6], t0, t6); \
	vpshufb128_amemld(&bcast[5], t0, t5); \
	vpshufb128_amemld(&bcast[4], t0, t4); \
	vpshufb128_amemld(&bcast[3], t0, t3); \
	vpshufb128_amemld(&bcast[2], t0, t2); \
	vpshufb128_amemld(&bcast[1], t0, t1); \
	\
	vpxor128(t3, x4, x4); \
	vpxor128_amemld(&mem_cd[0], x4, x4); \
	\
	load_zero(t3); \
	vpshufb128(t3, t0, t0); \
	\
	vpxor128(t2, x5, x5); \
	vpxor128_amemld(&mem_cd[1], x5, x5); \
	\
	vpxor128(t1, x6, x6); \
	vpxor128_amemld(&mem_cd[2], x6, x6); \
	\
	vpxor128(t0, x7, x7); \
	vpxor128_amemld(&mem_cd[3], x7, x7); \
	\
	vpxor128(t7, x0, x0); \
	vpxor128_amemld(&mem_cd[4], x0, x0); \
	\
	vpxor128(t6, x1, x1); \
	vpxor128_amemld(&mem_cd[5], x1, x1); \
	\
	vpxor128(t5, x2, x2); \
	vpxor128_amemld(&mem_cd[6], x2, x2); \
	\
	vpxor128(t4, x3, x3); \
	vpxor128_amemld(&mem_cd[7], x3, x3);

/*
 * IN/OUT:
 *  x0..x7: byte-sliced AB state preloaded
 *  mem_ab: byte-sliced AB state in memory
 *  mem_cb: byte-sliced CD state in memory
 */
#define two_roundsm16(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, i, dir, store_ab) \
	roundsm16(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		  y6, y7, mem_cd, ctx->key_table[(i)]); \
	\
	vmovdqa128_memst(x4, &mem_cd[0]); \
	vmovdqa128_memst(x5, &mem_cd[1]); \
	vmovdqa128_memst(x6, &mem_cd[2]); \
	vmovdqa128_memst(x7, &mem_cd[3]); \
	vmovdqa128_memst(x0, &mem_cd[4]); \
	vmovdqa128_memst(x1, &mem_cd[5]); \
	vmovdqa128_memst(x2, &mem_cd[6]); \
	vmovdqa128_memst(x3, &mem_cd[7]); \
	\
	roundsm16(x4, x5, x6, x7, x0, x1, x2, x3, y0, y1, y2, y3, y4, y5, \
		  y6, y7, mem_ab, ctx->key_table[(i) + (dir)]); \
	\
	store_ab(x0, x1, x2, x3, x4, x5, x6, x7, mem_ab);

#define dummy_store(x0, x1, x2, x3, x4, x5, x6, x7, mem_ab) /* do nothing */

#define store_ab_state(x0, x1, x2, x3, x4, x5, x6, x7, mem_ab) \
	/* Store new AB state */ \
	vmovdqa128_memst(x0, &mem_ab[0]); \
	vmovdqa128_memst(x1, &mem_ab[1]); \
	vmovdqa128_memst(x2, &mem_ab[2]); \
	vmovdqa128_memst(x3, &mem_ab[3]); \
	vmovdqa128_memst(x4, &mem_ab[4]); \
	vmovdqa128_memst(x5, &mem_ab[5]); \
	vmovdqa128_memst(x6, &mem_ab[6]); \
	vmovdqa128_memst(x7, &mem_ab[7]);

#define enc_rounds16(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, i) \
	two_roundsm16(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, (i) + 2, 1, store_ab_state); \
	two_roundsm16(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, (i) + 4, 1, store_ab_state); \
	two_roundsm16(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, (i) + 6, 1, dummy_store);

#define dec_rounds16(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, i) \
	two_roundsm16(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, (i) + 7, -1, store_ab_state); \
	two_roundsm16(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, (i) + 5, -1, store_ab_state); \
	two_roundsm16(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, (i) + 3, -1, dummy_store);

/*
 * IN:
 *  v0..3: byte-sliced 32-bit integers
 * OUT:
 *  v0..3: (IN <<< 1)
 */
#define rol32_1_16(v0, v1, v2, v3, t0, t1, t2, zero) \
	if_vpsrlb128(vpsrlb128(7, v0, t0)); \
	if_not_vpsrlb128(vpcmpgtb128(v0, zero, t0)); \
	vpaddb128(v0, v0, v0); \
	if_not_vpsrlb128(vpabsb128(t0, t0)); \
	\
	if_vpsrlb128(vpsrlb128(7, v1, t1)); \
	if_not_vpsrlb128(vpcmpgtb128(v1, zero, t1)); \
	vpaddb128(v1, v1, v1); \
	if_not_vpsrlb128(vpabsb128(t1, t1)); \
	\
	if_vpsrlb128(vpsrlb128(7, v2, t2)); \
	if_not_vpsrlb128(vpcmpgtb128(v2, zero, t2)); \
	vpaddb128(v2, v2, v2); \
	if_not_vpsrlb128(vpabsb128(t2, t2)); \
	\
	vpor128(t0, v1, v1); \
	\
	if_vpsrlb128(vpsrlb128(7, v3, t0)); \
	if_not_vpsrlb128(vpcmpgtb128(v3, zero, t0)); \
	vpaddb128(v3, v3, v3); \
	if_not_vpsrlb128(vpabsb128(t0, t0)); \
	\
	vpor128(t1, v2, v2); \
	vpor128(t2, v3, v3); \
	vpor128(t0, v0, v0);

/*
 * IN:
 *   r: byte-sliced AB state in memory
 *   l: byte-sliced CD state in memory
 * OUT:
 *   x0..x7: new byte-sliced CD state
 */
#define fls16(l, l0, l1, l2, l3, l4, l5, l6, l7, r, t0, t1, t2, t3, tt0, \
	      tt1, tt2, tt3, kl, kr) \
	/* \
	 * t0 = kll; \
	 * t0 &= ll; \
	 * lr ^= rol32(t0, 1); \
	 */ \
	load_zero(tt0); \
	vmovd128_amemld(0, kl, t0); \
	vpshufb128(tt0, t0, t3); \
	vpshufb128_amemld(&bcast[1], t0, t2); \
	vpshufb128_amemld(&bcast[2], t0, t1); \
	vpshufb128_amemld(&bcast[3], t0, t0); \
	\
	vpand128(l0, t0, t0); \
	vpand128(l1, t1, t1); \
	vpand128(l2, t2, t2); \
	vpand128(l3, t3, t3); \
	\
	rol32_1_16(t3, t2, t1, t0, tt1, tt2, tt3, tt0); \
	\
	vpxor128(l4, t0, l4); \
	vmovdqa128_memst(l4, &l[4]); \
	vpxor128(l5, t1, l5); \
	vmovdqa128_memst(l5, &l[5]); \
	vpxor128(l6, t2, l6); \
	vmovdqa128_memst(l6, &l[6]); \
	vpxor128(l7, t3, l7); \
	vmovdqa128_memst(l7, &l[7]); \
	\
	/* \
	 * t2 = krr; \
	 * t2 |= rr; \
	 * rl ^= t2; \
	 */ \
	\
	vmovd128_amemld(1, kr, t0); \
	vpshufb128(tt0, t0, t3); \
	vpshufb128_amemld(&bcast[1], t0, t2); \
	vpshufb128_amemld(&bcast[2], t0, t1); \
	vpshufb128_amemld(&bcast[3], t0, t0); \
	\
	vpor128_amemld(&r[4], t0, t0); \
	vpor128_amemld(&r[5], t1, t1); \
	vpor128_amemld(&r[6], t2, t2); \
	vpor128_amemld(&r[7], t3, t3); \
	\
	vpxor128_amemld(&r[0], t0, t0); \
	vpxor128_amemld(&r[1], t1, t1); \
	vpxor128_amemld(&r[2], t2, t2); \
	vpxor128_amemld(&r[3], t3, t3); \
	vmovdqa128_memst(t0, &r[0]); \
	vmovdqa128_memst(t1, &r[1]); \
	vmovdqa128_memst(t2, &r[2]); \
	vmovdqa128_memst(t3, &r[3]); \
	\
	/* \
	 * t2 = krl; \
	 * t2 &= rl; \
	 * rr ^= rol32(t2, 1); \
	 */ \
	vmovd128_amemld(0, kr, t0); \
	vpshufb128(tt0, t0, t3); \
	vpshufb128_amemld(&bcast[1], t0, t2); \
	vpshufb128_amemld(&bcast[2], t0, t1); \
	vpshufb128_amemld(&bcast[3], t0, t0); \
	\
	vpand128_amemld(&r[0], t0, t0); \
	vpand128_amemld(&r[1], t1, t1); \
	vpand128_amemld(&r[2], t2, t2); \
	vpand128_amemld(&r[3], t3, t3); \
	\
	rol32_1_16(t3, t2, t1, t0, tt1, tt2, tt3, tt0); \
	\
	vpxor128_amemld(&r[4], t0, t0); \
	vpxor128_amemld(&r[5], t1, t1); \
	vpxor128_amemld(&r[6], t2, t2); \
	vpxor128_amemld(&r[7], t3, t3); \
	vmovdqa128_memst(t0, &r[4]); \
	vmovdqa128_memst(t1, &r[5]); \
	vmovdqa128_memst(t2, &r[6]); \
	vmovdqa128_memst(t3, &r[7]); \
	\
	/* \
	 * t0 = klr; \
	 * t0 |= lr; \
	 * ll ^= t0; \
	 */ \
	\
	vmovd128_amemld(1, kl, t0); \
	vpshufb128(tt0, t0, t3); \
	vpshufb128_amemld(&bcast[1], t0, t2); \
	vpshufb128_amemld(&bcast[2], t0, t1); \
	vpshufb128_amemld(&bcast[3], t0, t0); \
	\
	vpor128(l4, t0, t0); \
	vpor128(l5, t1, t1); \
	vpor128(l6, t2, t2); \
	vpor128(l7, t3, t3); \
	\
	vpxor128(l0, t0, l0); \
	vmovdqa128_memst(l0, &l[0]); \
	vpxor128(l1, t1, l1); \
	vmovdqa128_memst(l1, &l[1]); \
	vpxor128(l2, t2, l2); \
	vmovdqa128_memst(l2, &l[2]); \
	vpxor128(l3, t3, l3); \
	vmovdqa128_memst(l3, &l[3]);

#define byteslice_16x16b_fast(a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, \
			      a3, b3, c3, d3, st0, st1) \
	vmovdqa128_memst(d2, &st0); \
	vmovdqa128_memst(d3, &st1); \
	transpose_4x4(a0, a1, a2, a3, d2, d3); \
	transpose_4x4(b0, b1, b2, b3, d2, d3); \
	vmovdqa128_memld(&st0, d2); \
	vmovdqa128_memld(&st1, d3); \
	\
	vmovdqa128_memst(a0, &st0); \
	vmovdqa128_memst(a1, &st1); \
	transpose_4x4(c0, c1, c2, c3, a0, a1); \
	transpose_4x4(d0, d1, d2, d3, a0, a1); \
	\
	vmovdqa128_memld(&shufb_16x16b_stack, a0); \
	vmovdqa128_memld(&st1, a1); \
	vpshufb128(a0, a2, a2); \
	vpshufb128(a0, a3, a3); \
	vpshufb128(a0, b0, b0); \
	vpshufb128(a0, b1, b1); \
	vpshufb128(a0, b2, b2); \
	vpshufb128(a0, b3, b3); \
	vpshufb128(a0, a1, a1); \
	vpshufb128(a0, c0, c0); \
	vpshufb128(a0, c1, c1); \
	vpshufb128(a0, c2, c2); \
	vpshufb128(a0, c3, c3); \
	vpshufb128(a0, d0, d0); \
	vpshufb128(a0, d1, d1); \
	vpshufb128(a0, d2, d2); \
	vpshufb128(a0, d3, d3); \
	vmovdqa128_memst(d3, &st1); \
	vmovdqa128_memld(&st0, d3); \
	vpshufb128(a0, d3, a0); \
	vmovdqa128_memst(d2, &st0); \
	\
	transpose_4x4(a0, b0, c0, d0, d2, d3); \
	transpose_4x4(a1, b1, c1, d1, d2, d3); \
	vmovdqa128_memld(&st0, d2); \
	vmovdqa128_memld(&st1, d3); \
	\
	vmovdqa128_memst(b0, &st0); \
	vmovdqa128_memst(b1, &st1); \
	transpose_4x4(a2, b2, c2, d2, b0, b1); \
	transpose_4x4(a3, b3, c3, d3, b0, b1); \
	vmovdqa128_memld(&st0, b0); \
	vmovdqa128_memld(&st1, b1); \
	/* does not adjust output bytes inside vectors */

/* load blocks to registers and apply pre-whitening */
#define inpack16_pre(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		     y6, y7, rio, key) \
	vmovq128_amemld(&(key), x0); \
	vpshufb128_amemld(&pack_bswap_stack, x0, x0); \
	\
	vpxor128_memld((rio) + 0 * 16, x0, y7); \
	vpxor128_memld((rio) + 1 * 16, x0, y6); \
	vpxor128_memld((rio) + 2 * 16, x0, y5); \
	vpxor128_memld((rio) + 3 * 16, x0, y4); \
	vpxor128_memld((rio) + 4 * 16, x0, y3); \
	vpxor128_memld((rio) + 5 * 16, x0, y2); \
	vpxor128_memld((rio) + 6 * 16, x0, y1); \
	vpxor128_memld((rio) + 7 * 16, x0, y0); \
	vpxor128_memld((rio) + 8 * 16, x0, x7); \
	vpxor128_memld((rio) + 9 * 16, x0, x6); \
	vpxor128_memld((rio) + 10 * 16, x0, x5); \
	vpxor128_memld((rio) + 11 * 16, x0, x4); \
	vpxor128_memld((rio) + 12 * 16, x0, x3); \
	vpxor128_memld((rio) + 13 * 16, x0, x2); \
	vpxor128_memld((rio) + 14 * 16, x0, x1); \
	vpxor128_memld((rio) + 15 * 16, x0, x0);

/* byteslice pre-whitened blocks and store to temporary memory */
#define inpack16_post(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd) \
	byteslice_16x16b_fast(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, \
			      y4, y5, y6, y7, mem_ab[0], mem_cd[0]); \
	\
	vmovdqa128_memst(x0, &mem_ab[0]); \
	vmovdqa128_memst(x1, &mem_ab[1]); \
	vmovdqa128_memst(x2, &mem_ab[2]); \
	vmovdqa128_memst(x3, &mem_ab[3]); \
	vmovdqa128_memst(x4, &mem_ab[4]); \
	vmovdqa128_memst(x5, &mem_ab[5]); \
	vmovdqa128_memst(x6, &mem_ab[6]); \
	vmovdqa128_memst(x7, &mem_ab[7]); \
	vmovdqa128_memst(y0, &mem_cd[0]); \
	vmovdqa128_memst(y1, &mem_cd[1]); \
	vmovdqa128_memst(y2, &mem_cd[2]); \
	vmovdqa128_memst(y3, &mem_cd[3]); \
	vmovdqa128_memst(y4, &mem_cd[4]); \
	vmovdqa128_memst(y5, &mem_cd[5]); \
	vmovdqa128_memst(y6, &mem_cd[6]); \
	vmovdqa128_memst(y7, &mem_cd[7]);

/* de-byteslice, apply post-whitening and store blocks */
#define outunpack16(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, \
		    y5, y6, y7, key, stack_tmp0, stack_tmp1) \
	byteslice_16x16b_fast(y0, y4, x0, x4, y1, y5, x1, x5, y2, y6, x2, x6, \
			      y3, y7, x3, x7, stack_tmp0, stack_tmp1); \
	\
	vmovdqa128_memst(x0, &stack_tmp0); \
	\
	vmovq128_amemld(&(key), x0); \
	vpshufb128_amemld(&pack_bswap_stack, x0, x0); \
	\
	vpxor128(x0, y7, y7); \
	vpxor128(x0, y6, y6); \
	vpxor128(x0, y5, y5); \
	vpxor128(x0, y4, y4); \
	vpxor128(x0, y3, y3); \
	vpxor128(x0, y2, y2); \
	vpxor128(x0, y1, y1); \
	vpxor128(x0, y0, y0); \
	vpxor128(x0, x7, x7); \
	vpxor128(x0, x6, x6); \
	vpxor128(x0, x5, x5); \
	vpxor128(x0, x4, x4); \
	vpxor128(x0, x3, x3); \
	vpxor128(x0, x2, x2); \
	vpxor128(x0, x1, x1); \
	vpxor128_amemld(&stack_tmp0, x0, x0);

#define write_output(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		     y6, y7, rio) \
	vmovdqu128_memst(x0, (rio) + 0 * 16); \
	vmovdqu128_memst(x1, (rio) + 1 * 16); \
	vmovdqu128_memst(x2, (rio) + 2 * 16); \
	vmovdqu128_memst(x3, (rio) + 3 * 16); \
	vmovdqu128_memst(x4, (rio) + 4 * 16); \
	vmovdqu128_memst(x5, (rio) + 5 * 16); \
	vmovdqu128_memst(x6, (rio) + 6 * 16); \
	vmovdqu128_memst(x7, (rio) + 7 * 16); \
	vmovdqu128_memst(y0, (rio) + 8 * 16); \
	vmovdqu128_memst(y1, (rio) + 9 * 16); \
	vmovdqu128_memst(y2, (rio) + 10 * 16); \
	vmovdqu128_memst(y3, (rio) + 11 * 16); \
	vmovdqu128_memst(y4, (rio) + 12 * 16); \
	vmovdqu128_memst(y5, (rio) + 13 * 16); \
	vmovdqu128_memst(y6, (rio) + 14 * 16); \
	vmovdqu128_memst(y7, (rio) + 15 * 16);

/**********************************************************************
  macros for defining constant vectors
 **********************************************************************/
#define SWAP_LE64(x) (x)

#define M128I_BYTE(a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7) \
	{ \
	  SWAP_LE64((((a0) & 0xffULL) << 0) | \
		    (((a1) & 0xffULL) << 8) | \
		    (((a2) & 0xffULL) << 16) | \
		    (((a3) & 0xffULL) << 24) | \
		    (((a4) & 0xffULL) << 32) | \
		    (((a5) & 0xffULL) << 40) | \
		    (((a6) & 0xffULL) << 48) | \
		    (((a7) & 0xffULL) << 56)), \
	  SWAP_LE64((((b0) & 0xffULL) << 0) | \
		    (((b1) & 0xffULL) << 8) | \
		    (((b2) & 0xffULL) << 16) | \
		    (((b3) & 0xffULL) << 24) | \
		    (((b4) & 0xffULL) << 32) | \
		    (((b5) & 0xffULL) << 40) | \
		    (((b6) & 0xffULL) << 48) | \
		    (((b7) & 0xffULL) << 56)) \
	}

#define PSHUFD_MASK_TO_PSHUFB_MASK(m32) \
	M128I_BYTE(((((m32) >> 0) & 0x03) * 4) + 0, \
		   ((((m32) >> 0) & 0x03) * 4) + 1, \
		   ((((m32) >> 0) & 0x03) * 4) + 2, \
		   ((((m32) >> 0) & 0x03) * 4) + 3, \
		   ((((m32) >> 2) & 0x03) * 4) + 0, \
		   ((((m32) >> 2) & 0x03) * 4) + 1, \
		   ((((m32) >> 2) & 0x03) * 4) + 2, \
		   ((((m32) >> 2) & 0x03) * 4) + 3, \
		   ((((m32) >> 4) & 0x03) * 4) + 0, \
		   ((((m32) >> 4) & 0x03) * 4) + 1, \
		   ((((m32) >> 4) & 0x03) * 4) + 2, \
		   ((((m32) >> 4) & 0x03) * 4) + 3, \
		   ((((m32) >> 6) & 0x03) * 4) + 0, \
		   ((((m32) >> 6) & 0x03) * 4) + 1, \
		   ((((m32) >> 6) & 0x03) * 4) + 2, \
		   ((((m32) >> 6) & 0x03) * 4) + 3)

#define M128I_U32(a0, a1, b0, b1) \
	{ \
	  SWAP_LE64((((a0) & 0xffffffffULL) << 0) | \
		    (((a1) & 0xffffffffULL) << 32)), \
	  SWAP_LE64((((b0) & 0xffffffffULL) << 0) | \
		    (((b1) & 0xffffffffULL) << 32)) \
	}

#define M128I_REP16(x) { (0x0101010101010101ULL * (x)), (0x0101010101010101ULL * (x)) }

#define SHUFB_BYTES(idx) \
	(((0 + (idx)) << 0)  | ((4 + (idx)) << 8) | \
	 ((8 + (idx)) << 16) | ((12 + (idx)) << 24))

typedef uint64_t uint64_unaligned_t __attribute__((aligned(1), may_alias));

static const __m128i_mem shufb_16x16b =
  M128I_U32(SHUFB_BYTES(0), SHUFB_BYTES(1), SHUFB_BYTES(2), SHUFB_BYTES(3));

static const __m128i_mem pack_bswap =
  M128I_U32(0x00010203, 0x04050607, 0x0f0f0f0f, 0x0f0f0f0f);

static const __m128i_mem bcast[8] =
{
  M128I_REP16(0), M128I_REP16(1), M128I_REP16(2), M128I_REP16(3),
  M128I_REP16(4), M128I_REP16(5), M128I_REP16(6), M128I_REP16(7)
};

/*
 * pre-SubByte transform
 *
 * pre-lookup for sbox1, sbox2, sbox3:
 *   swap_bitendianness(
 *       isom_map_camellia_to_aes(
 *           camellia_f(
 *               swap_bitendianess(in)
 *           )
 *       )
 *   )
 *
 * (note: '⊕ 0xc5' inside camellia_f())
 */
static const __m128i_mem pre_tf_lo_s1 =
  M128I_BYTE(0x45, 0xe8, 0x40, 0xed, 0x2e, 0x83, 0x2b, 0x86,
	     0x4b, 0xe6, 0x4e, 0xe3, 0x20, 0x8d, 0x25, 0x88);

static const __m128i_mem pre_tf_hi_s1 =
  M128I_BYTE(0x00, 0x51, 0xf1, 0xa0, 0x8a, 0xdb, 0x7b, 0x2a,
	     0x09, 0x58, 0xf8, 0xa9, 0x83, 0xd2, 0x72, 0x23);

/*
 * pre-SubByte transform
 *
 * pre-lookup for sbox4:
 *   swap_bitendianness(
 *       isom_map_camellia_to_aes(
 *           camellia_f(
 *               swap_bitendianess(in <<< 1)
 *           )
 *       )
 *   )
 *
 * (note: '⊕ 0xc5' inside camellia_f())
 */
static const __m128i_mem pre_tf_lo_s4 =
  M128I_BYTE(0x45, 0x40, 0x2e, 0x2b, 0x4b, 0x4e, 0x20, 0x25,
	     0x14, 0x11, 0x7f, 0x7a, 0x1a, 0x1f, 0x71, 0x74);

static const __m128i_mem pre_tf_hi_s4 =
  M128I_BYTE(0x00, 0xf1, 0x8a, 0x7b, 0x09, 0xf8, 0x83, 0x72,
	     0xad, 0x5c, 0x27, 0xd6, 0xa4, 0x55, 0x2e, 0xdf);

/*
 * post-SubByte transform
 *
 * post-lookup for sbox1, sbox4:
 *  swap_bitendianness(
 *      camellia_h(
 *          isom_map_aes_to_camellia(
 *              swap_bitendianness(
 *                  aes_inverse_affine_transform(in)
 *              )
 *          )
 *      )
 *  )
 *
 * (note: '⊕ 0x6e' inside camellia_h())
 */
static const __m128i_mem post_tf_lo_s1 =
  M128I_BYTE(0x3c, 0xcc, 0xcf, 0x3f, 0x32, 0xc2, 0xc1, 0x31,
	     0xdc, 0x2c, 0x2f, 0xdf, 0xd2, 0x22, 0x21, 0xd1);

static const __m128i_mem post_tf_hi_s1 =
  M128I_BYTE(0x00, 0xf9, 0x86, 0x7f, 0xd7, 0x2e, 0x51, 0xa8,
	     0xa4, 0x5d, 0x22, 0xdb, 0x73, 0x8a, 0xf5, 0x0c);

/*
 * post-SubByte transform
 *
 * post-lookup for sbox2:
 *  swap_bitendianness(
 *      camellia_h(
 *          isom_map_aes_to_camellia(
 *              swap_bitendianness(
 *                  aes_inverse_affine_transform(in)
 *              )
 *          )
 *      )
 *  ) <<< 1
 *
 * (note: '⊕ 0x6e' inside camellia_h())
 */
static const __m128i_mem post_tf_lo_s2 =
  M128I_BYTE(0x78, 0x99, 0x9f, 0x7e, 0x64, 0x85, 0x83, 0x62,
	     0xb9, 0x58, 0x5e, 0xbf, 0xa5, 0x44, 0x42, 0xa3);

static const __m128i_mem post_tf_hi_s2 =
  M128I_BYTE(0x00, 0xf3, 0x0d, 0xfe, 0xaf, 0x5c, 0xa2, 0x51,
	     0x49, 0xba, 0x44, 0xb7, 0xe6, 0x15, 0xeb, 0x18);

/*
 * post-SubByte transform
 *
 * post-lookup for sbox3:
 *  swap_bitendianness(
 *      camellia_h(
 *          isom_map_aes_to_camellia(
 *              swap_bitendianness(
 *                  aes_inverse_affine_transform(in)
 *              )
 *          )
 *      )
 *  ) >>> 1
 *
 * (note: '⊕ 0x6e' inside camellia_h())
 */
static const __m128i_mem post_tf_lo_s3 =
  M128I_BYTE(0x1e, 0x66, 0xe7, 0x9f, 0x19, 0x61, 0xe0, 0x98,
	     0x6e, 0x16, 0x97, 0xef, 0x69, 0x11, 0x90, 0xe8);

static const __m128i_mem post_tf_hi_s3 =
  M128I_BYTE(0x00, 0xfc, 0x43, 0xbf, 0xeb, 0x17, 0xa8, 0x54,
	     0x52, 0xae, 0x11, 0xed, 0xb9, 0x45, 0xfa, 0x06);

/* For isolating SubBytes from AESENCLAST, inverse shift row */
static const __m128i_mem inv_shift_row =
  M128I_BYTE(0x00, 0x0d, 0x0a, 0x07, 0x04, 0x01, 0x0e, 0x0b,
	     0x08, 0x05, 0x02, 0x0f, 0x0c, 0x09, 0x06, 0x03);

/* 4-bit mask */
static const __m128i_mem mask_0f =
  M128I_U32(0x0f0f0f0f, 0x0f0f0f0f, 0x0f0f0f0f, 0x0f0f0f0f);


/* Encrypts 16 input block from IN and writes result to OUT. IN and OUT may
 * unaligned pointers. */
void camellia_encrypt_16blks_simd128(struct camellia_simd_ctx *ctx, void *vout,
				     const void *vin)
{
  char *out = vout;
  const char *in = vin;
  __m128i x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15;
  __m128i_mem ab[8], cd[8];
  __m128i_mem tmp0, tmp1;
  unsigned int lastk, k;
  frequent_constants_declare;

  prepare_frequent_constants();

  if (ctx->key_length > 16)
    lastk = 32;
  else
    lastk = 24;

  inpack16_pre(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14,
	       x15, in, ctx->key_table[0]);

  inpack16_post(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14,
		x15, ab, cd);

  k = 0;
  while (1) {
    enc_rounds16(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14,
	         x15, ab, cd, k);

    if (k == lastk - 8)
      break;

    fls16(ab, x0, x1, x2, x3, x4, x5, x6, x7, cd, x8, x9, x10, x11, x12, x13, x14,
	  x15, &ctx->key_table[k + 8], &ctx->key_table[k + 9]);

    k += 8;
  }

  /* load CD for output */
  vmovdqa128_memld(&cd[0], x8);
  vmovdqa128_memld(&cd[1], x9);
  vmovdqa128_memld(&cd[2], x10);
  vmovdqa128_memld(&cd[3], x11);
  vmovdqa128_memld(&cd[4], x12);
  vmovdqa128_memld(&cd[5], x13);
  vmovdqa128_memld(&cd[6], x14);
  vmovdqa128_memld(&cd[7], x15);

  outunpack16(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14,
	      x15, ctx->key_table[lastk], tmp0, tmp1);

  write_output(x7, x6, x5, x4, x3, x2, x1, x0, x15, x14, x13, x12, x11, x10, x9,
	       x8, out);
}

/* Decrypts 16 input block from IN and writes result to OUT. IN and OUT may
 * unaligned pointers. */
void camellia_decrypt_16blks_simd128(struct camellia_simd_ctx *ctx, void *vout,
				     const void *vin)
{
  char *out = vout;
  const char *in = vin;
  __m128i x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15;
  __m128i_mem ab[8], cd[8];
  __m128i_mem tmp0, tmp1;
  unsigned int firstk, k;
  frequent_constants_declare;

  prepare_frequent_constants();

  if (ctx->key_length > 16)
    firstk = 32;
  else
    firstk = 24;

  inpack16_pre(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14,
	       x15, in, ctx->key_table[firstk]);

  inpack16_post(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14,
		x15, ab, cd);

  k = firstk - 8;
  while (1) {
    dec_rounds16(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13,
		 x14, x15, ab, cd, k);

    if (k == 0)
      break;

    fls16(ab, x0, x1, x2, x3, x4, x5, x6, x7, cd, x8, x9, x10, x11, x12, x13,
	  x14, x15, &ctx->key_table[k + 1], &ctx->key_table[k]);

    k -= 8;
  }

  /* load CD for output */
  vmovdqa128_memld(&cd[0], x8);
  vmovdqa128_memld(&cd[1], x9);
  vmovdqa128_memld(&cd[2], x10);
  vmovdqa128_memld(&cd[3], x11);
  vmovdqa128_memld(&cd[4], x12);
  vmovdqa128_memld(&cd[5], x13);
  vmovdqa128_memld(&cd[6], x14);
  vmovdqa128_memld(&cd[7], x15);

  outunpack16(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14,
	      x15, ctx->key_table[0], tmp0, tmp1);

  write_output(x7, x6, x5, x4, x3, x2, x1, x0, x15, x14, x13, x12, x11, x10, x9,
	       x8, out);
}

/**********************************************************************
  1-way camellia
 **********************************************************************/

/* Camellia F-function, 1-way SIMD128. */
#define camellia_f_core(ab, x, t0, t1, t2, t3, t4, inv_shift_row_n_s2n3_shuffle, \
			_0f0f0f0fmask, pre_s1lo_mask, pre_s1hi_mask, \
			sp1mask, sp2mask, sp3mask, sp4mask, fn_out_xor, \
			out_xor_dst) \
	/* \
	 * S-function with AES subbytes \
	 */ \
	\
	vmovdqa128_memld(&pre_tf_lo_s4, t0); \
	vmovdqa128_memld(&pre_tf_hi_s4, t1); \
	\
	/* prefilter sboxes s1,s2,s3 */ \
	split_nibbles(t2, x, ab, _0f0f0f0fmask); \
	filter_8bit_nibbles(t4, t2, x, pre_s1lo_mask, pre_s1hi_mask, t3); \
	if_not_aes_subbytes(load_zero(t3)); \
	\
	/* prefilter sbox s4 */ \
	filter_8bit_nibbles(x, t2, x, t0, t1, t2); \
	\
	vmovdqa128_memld(&post_tf_lo_s1, t0); \
	vmovdqa128_memld(&post_tf_hi_s1, t1); \
	\
	if_not_aes_subbytes(/* AES subbytes + AES shift rows */); \
	if_not_aes_subbytes(aes_subbytes_and_shuf_and_xor(t3, t4, t4)); \
	if_not_aes_subbytes(aes_subbytes_and_shuf_and_xor(t3, x, x)); \
	\
	if_aes_subbytes(/* AES subbytes */); \
	if_aes_subbytes(aes_subbytes(t4, t4)); \
	if_aes_subbytes(aes_subbytes(x, x)); \
	\
	/* postfilter sboxes s1,s2,s3 */ \
	filter_8bit(t4, t0, t1, _0f0f0f0fmask, t2); \
	\
	/* postfilter sbox s4 */ \
	filter_8bit(x, t0, t1, _0f0f0f0fmask, t2); \
	\
	/* output rotation for sbox2 (<<< 1) */ \
	/* output rotation for sbox3 (>>> 1) */ \
	/* permutation */ \
	if_vprolb128(vpshufb128(sp2mask, t4, t0)); \
	if_vprolb128(vpshufb128(sp3mask, t4, t1)); \
	if_vprolb128(vpshufb128(sp1mask, t4, t4)); \
	if_vprolb128(vpshufb128(sp4mask, x, x)); \
	if_vprolb128(vprolb128(1, t0, t0, t2)); \
	if_vprolb128(vprolb128(7, t1, t1, t3)); \
	if_not_vprolb128(aes_inv_shuf(inv_shift_row_n_s2n3_shuffle, t4, t1)); \
	if_not_vprolb128(vpshufb128(sp1mask, t4, t4)); \
	if_not_vprolb128(vpshufb128(sp4mask, x, x)); \
	if_not_vprolb128(vpaddb128(t1, t1, t2)); \
	if_not_vprolb128(vpsrl_byte_128(7, t1, t0)); \
	if_not_vprolb128(vpsll_byte_128(7, t1, t3)); \
	if_not_vprolb128(vpor128(t0, t2, t0)); \
	if_not_vprolb128(vpsrl_byte_128(1, t1, t1)); \
	if_not_vprolb128(vpshufb128(sp2mask, t0, t0)); \
	if_not_vprolb128(vpor128(t1, t3, t1)); \
	if_not_vprolb128(vpshufb128(sp3mask, t1, t1)); \
	\
	vpxor128(x, t4, t4); \
	vpxor128(t4, t0, t0); \
	vpxor128(t1, t0, t0); \
	vpsrldq128(8, t0, x); \
	fn_out_xor(t0, x, out_xor_dst);

#define camellia_f_xor_x(t0, x, _) \
	vpxor128(t0, x, x);

#define camellia_f_xor_cd(t0, x, cd) \
	vpxor128(t0, cd, cd); \
	vpxor128(x, cd, cd);

#define preload_camellia_f_consts() \
	if_not_vprolb128(vmovdqa128_memld(&inv_shift_row_and_unpcklbw_sp2n3_swap32, x9)); \
	vmovdqa128_memld(&mask_0f, x10); \
	vmovdqa128_memld(&pre_tf_lo_s1, x11); \
	vmovdqa128_memld(&pre_tf_hi_s1, x12); \
	vmovdqa128_memld(&sp1mask_swap32, x13); \
	vmovdqa128_memld(&sp2mask_swap32, x14); \
	vmovdqa128_memld(&sp3mask_swap32, x15); \
	vmovdqa128_memld(&sp4mask_swap32, x8);

#define do_camellia_f(ab, cd, x, t0, t1, t2, t3, t4) \
	camellia_f_core(ab, x, t0, t1, t2, t3, t4, \
			x9, x10, x11, x12, \
			x13, x14, x15, x8, \
			camellia_f_xor_cd, cd);

#define add_roundkey_blk1(cd, t0, key) \
	vmovq128_amemld(&(key), t0); \
	vpxor128(t0, cd, cd);

#define do_vprold(s, x, t0) \
	vpslld128((s), x, t0); \
	vpsrld128((32-(s)), x, x); \
	vpxor128(t0, x, x);

#define do_fls_blk1(ll, lr, rl, rr, t0, t1, kll_klr, krl_krr) \
	vmovd128_amemld(0, kll_klr, t0); \
	vpand128(ll, t0, t0); \
	do_vprold(1, t0, t1); \
	vpxor128(t0, lr, lr); \
	vmovd128_amemld(1, kll_klr, t1); \
	vpor128(lr, t1, t1); \
	vpxor128(t1, ll, ll); \
	\
	vmovd128_amemld(1, krl_krr, t0); \
	vpor128(rr, t0, t0); \
	vpxor128(t0, rl, rl); \
	vmovd128_amemld(0, krl_krr, t1); \
	vpand128(rl, t1, t1); \
	do_vprold(1, t1, t0); \
	vpxor128(t1, rr, rr);

#define roundsm_blk1(ab, cd, t0, t1, t2, t3, t4, t5, key) \
	add_roundkey_blk1(cd, t0, key); \
	do_camellia_f(ab, cd, t0, t1, t2, t3, t4, t5);

#define two_roundsm_blk1(ab, cd, t0, t1, t2, t3, t4, t5, i, dir) \
	roundsm_blk1(ab, cd, t0, t1, t2, t3, t4, t5, \
		     ctx->key_table[(i)]); \
	roundsm_blk1(cd, ab, t0, t1, t2, t3, t4, t5, \
		     ctx->key_table[(i) + (dir)]);

#define enc_rounds_blk1(ab, cd, t0, t1, t2, t3, t4, t5, i) \
	two_roundsm_blk1(ab, cd, t0, t1, t2, t3, t4, t5, (i) + 2, 1); \
	two_roundsm_blk1(ab, cd, t0, t1, t2, t3, t4, t5, (i) + 4, 1); \
	two_roundsm_blk1(ab, cd, t0, t1, t2, t3, t4, t5, (i) + 6, 1);

#define dec_rounds_blk1(ab, cd, t0, t1, t2, t3, t4, t5, i) \
	two_roundsm_blk1(ab, cd, t0, t1, t2, t3, t4, t5, (i) + 7, -1); \
	two_roundsm_blk1(ab, cd, t0, t1, t2, t3, t4, t5, (i) + 5, -1); \
	two_roundsm_blk1(ab, cd, t0, t1, t2, t3, t4, t5, (i) + 3, -1);

#define fls_blk1(ll_lr, rl_rr, tmp_lr, tmp_rr, t0, t1, kll_klr, krl_krr) \
	vpsrlq128(32, ll_lr, tmp_lr); \
	vpsrlq128(32, rl_rr, tmp_rr); \
	do_fls_blk1(ll_lr, tmp_lr, rl_rr, tmp_rr, t0, t1, kll_klr, krl_krr); \
	vpunpckldq128(tmp_lr, ll_lr, ll_lr); \
	vpunpckldq128(tmp_rr, rl_rr, rl_rr);

#define inpack_blk1(ab, cd, src, t0, t1, key) \
	vmovdqa128_memld(&pack_bswap, t0); \
	vmovq128_amemld(&(key), t1); \
	vmovq128_memld(src, ab); \
	vmovq128_memld((const uint8_t *)(src) + 8, cd); \
	vpshufb128(t0, ab, ab); \
	vpshufb128(t0, cd, cd); \
	vpxor128(t1, ab, ab);

#define outunpack_blk1(ab, cd, dst, t0, t1, key) \
	vmovdqa128_memld(&pack_bswap, t0); \
	vmovq128_amemld(&(key), t1); \
	vpxor128(t1, cd, cd); \
	vpshufb128(t0, ab, ab); \
	vpshufb128(t0, cd, cd); \
	vmovq128_memst(cd, dst); \
	vmovq128_memst(ab, (uint8_t *)(dst) + 8);

if_not_vprolb128(
  static const __m128i_mem inv_shift_row_and_unpcklbw_sp2n3_swap32 =
    M128I_BYTE(0x04, 0xff, 0x01, 0xff, 0x0e, 0xff, 0x0b, 0xff,
	       0x00, 0xff, 0x0d, 0xff, 0x0a, 0xff, 0x07, 0xff);
)

static const __m128i_mem sp1mask_swap32 =
  if_aes_subbytes(M128I_BYTE(0xff, 0x04, 0x04, 0x04, 0xff, 0x04, 0x04, 0x04,
			     0xff, 0x03, 0x03, 0x03, 0x03, 0xff, 0xff, 0x03))
  if_not_aes_subbytes(M128I_BYTE(0xff, 0x04, 0x04, 0x04, 0xff, 0x04, 0x04, 0x04,
				 0xff, 0x07, 0x07, 0x07, 0x07, 0xff, 0xff, 0x07));

static const __m128i_mem sp2mask_swap32 =
  if_aes_subbytes(if_vprolb128(M128I_BYTE(0x07, 0x07, 0x07, 0xff, 0x07, 0x07, 0x07, 0xff,
					  0x02, 0x02, 0x02, 0xff, 0xff, 0xff, 0x02, 0x02)))
  if_aes_subbytes(if_not_vprolb128(M128I_BYTE(0x0e, 0x0e, 0x0e, 0xff, 0x0e, 0x0e, 0x0e, 0xff,
					      0x0c, 0x0c, 0x0c, 0xff, 0xff, 0xff, 0x0c, 0x0c)))
  if_not_aes_subbytes(if_vprolb128(M128I_BYTE(0x0b, 0x0b, 0x0b, 0xff, 0x0b, 0x0b, 0x0b, 0xff,
					      0x0a, 0x0a, 0x0a, 0xff, 0xff, 0xff, 0x0a, 0x0a)))
  if_not_aes_subbytes(if_not_vprolb128(M128I_BYTE(0x06, 0x06, 0x06, 0xff, 0x06, 0x06, 0x06, 0xff,
						  0x0c, 0x0c, 0x0c, 0xff, 0xff, 0xff, 0x0c, 0x0c)));

static const __m128i_mem sp3mask_swap32 =
  if_aes_subbytes(if_vprolb128(M128I_BYTE(0x06, 0x06, 0xff, 0x06, 0x06, 0x06, 0xff, 0x06,
					  0x01, 0x01, 0xff, 0x01, 0xff, 0x01, 0x01, 0xff)))
  if_aes_subbytes(if_not_vprolb128(M128I_BYTE(0x04, 0x04, 0xff, 0x04, 0x04, 0x04, 0xff, 0x04,
					      0x02, 0x02, 0xff, 0x02, 0xff, 0x02, 0x02, 0xff)))
  if_not_aes_subbytes(if_vprolb128(M128I_BYTE(0x0e, 0x0e, 0xff, 0x0e, 0x0e, 0x0e, 0xff, 0x0e,
					      0x0d, 0x0d, 0xff, 0x0d, 0xff, 0x0d, 0x0d, 0xff)))
  if_not_aes_subbytes(if_not_vprolb128(M128I_BYTE(0x04, 0x04, 0xff, 0x04, 0x04, 0x04, 0xff, 0x04,
						  0x0a, 0x0a, 0xff, 0x0a, 0xff, 0x0a, 0x0a, 0xff)));

static const __m128i_mem sp4mask_swap32 =
  if_aes_subbytes(M128I_BYTE(0x00, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
			     0x05, 0xff, 0x05, 0x05, 0x05, 0xff, 0x05, 0x05))
  if_not_aes_subbytes(M128I_BYTE(0x00, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
				 0x01, 0xff, 0x01, 0x01, 0x01, 0xff, 0x01, 0x01));

int have_camellia_1blk_simd128(void)
{
  return 1;
}

void camellia_encrypt_1blk_simd128(struct camellia_simd_ctx *ctx, void *out,
				   const void *in, size_t nblocks)
{
  __m128i x0, x1, x2, x3, x4, x5, x6, x7, x8, x10, x11, x12, x13, x14, x15;
  __m128i x9 __attribute__((unused));
  unsigned int lastk, k;

  if (nblocks == 0)
    return;

  preload_camellia_f_consts();

  if (ctx->key_length > 16)
    lastk = 32;
  else
    lastk = 24;

  while (nblocks) {
    inpack_blk1(x0, x1, in, x2, x3, ctx->key_table[0]);
    in = (const char *)in + 16;

    k = 0;
    while (1) {
      enc_rounds_blk1(x0, x1, x2, x3, x4, x5, x6, x7, k);

      if (k == lastk - 8)
	break;

      fls_blk1(x0, x1, x2, x3, x4, x5,
	      &ctx->key_table[k + 8],
	      &ctx->key_table[k + 9]);

      k += 8;
    }

    outunpack_blk1(x0, x1, out, x2, x3, ctx->key_table[lastk]);
    out = (char *)out + 16;

    nblocks--;
  }
}

void camellia_decrypt_1blk_simd128(struct camellia_simd_ctx *ctx, void *out,
				   const void *in, size_t nblocks)
{
  __m128i x0, x1, x2, x3, x4, x5, x6, x7, x8, x10, x11, x12, x13, x14, x15;
  __m128i x9 __attribute__((unused));
  unsigned int firstk, k;

  if (nblocks == 0)
    return;

  preload_camellia_f_consts();

  if (ctx->key_length > 16)
    firstk = 32;
  else
    firstk = 24;

  while (nblocks) {
    inpack_blk1(x0, x1, in, x2, x3, ctx->key_table[firstk]);
    in = (const char *)in + 16;

    k = firstk - 8;
    while (1) {
      dec_rounds_blk1(x0, x1, x2, x3, x4, x5, x6, x7, k);

      if (k == 0)
	break;

      fls_blk1(x0, x1, x2, x3, x4, x5,
	      &ctx->key_table[k + 1],
	      &ctx->key_table[k + 0]);

      k -= 8;
    }

    outunpack_blk1(x0, x1, out, x2, x3, ctx->key_table[0]);
    out = (char *)out + 16;

    nblocks--;
  }
}

/********* Key setup **********************************************************/

/*
 * IN:
 *  ab: 64-bit AB state
 *  cd: 64-bit CD state
 */
#define camellia_f(ab, x, t0, t1, t2, t3, t4, inv_shift_row, \
		   _0f0f0f0fmask, pre_s1lo_mask, pre_s1hi_mask, key) \
	({ \
	  __m128i sp1mask, sp2mask, sp3mask, sp4mask; \
	  vmovq128_amemld(&(key), t0); \
	  vmovdqa128_memld(&sp1110111010011110mask, sp1mask); \
	  vmovdqa128_memld(&sp0222022222000222mask, sp2mask); \
	  vmovdqa128_memld(&sp3033303303303033mask, sp3mask); \
	  vmovdqa128_memld(&sp0044440444044404mask, sp4mask); \
	  vpxor128(ab, t0, x); \
	  camellia_f_core(x, x, t0, t1, t2, t3, t4, inv_shift_row, \
			  _0f0f0f0fmask, pre_s1lo_mask, pre_s1hi_mask, \
			  sp1mask, sp2mask, sp3mask, sp4mask, \
			  camellia_f_xor_x, _); \
	})

#define vec_rol128(in, out, nrol, t0) \
	vpshufd128_0x4e(in, out); \
	vpsllq128((nrol), in, t0); \
	vpsrlq128((64-(nrol)), out, out); \
	vpaddb128(t0, out, out);

#define vec_ror128(in, out, nror, t0) \
	vpshufd128_0x4e(in, out); \
	vpsrlq128((nror), in, t0); \
	vpsllq128((64-(nror)), out, out); \
	vpaddb128(t0, out, out);

#define U64_BYTE(a0, a1, a2, a3, b0, b1, b2, b3) \
	( \
	  SWAP_LE64((((a0) & 0xffULL) << 0) | \
		    (((a1) & 0xffULL) << 8) | \
		    (((a2) & 0xffULL) << 16) | \
		    (((a3) & 0xffULL) << 24) | \
		    (((b0) & 0xffULL) << 32) | \
		    (((b1) & 0xffULL) << 40) | \
		    (((b2) & 0xffULL) << 48) | \
		    (((b3) & 0xffULL) << 56)) \
	)

#define U64_U32(a0, b0) \
	( \
	  SWAP_LE64((((a0) & 0xffffffffULL) << 0) | \
		    (((b0) & 0xffffffffULL) << 32)) \
	)

static const __m128i_mem bswap128_mask =
  M128I_BYTE(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);

if_not_vprolb128(
  static const __m128i_mem inv_shift_row_and_unpcklbw =
    M128I_BYTE(0x00, 0xff, 0x0d, 0xff, 0x0a, 0xff, 0x07, 0xff,
	       0x04, 0xff, 0x01, 0xff, 0x0e, 0xff, 0x0b, 0xff);
)

static const __m128i_mem sp0044440444044404mask =
  if_aes_subbytes(M128I_U32(0xffff0404, 0x0404ff04, 0x0101ff01, 0x0101ff01))
  if_not_aes_subbytes(M128I_U32(0xffff0404, 0x0404ff04, 0x0d0dff0d, 0x0d0dff0d));

static const __m128i_mem sp1110111010011110mask =
  if_aes_subbytes(M128I_U32(0x000000ff, 0x000000ff, 0x07ffff07, 0x070707ff))
  if_not_aes_subbytes(M128I_U32(0x000000ff, 0x000000ff, 0x0bffff0b, 0x0b0b0bff));

static const __m128i_mem sp0222022222000222mask =
  if_aes_subbytes(if_vprolb128(M128I_U32(0xff030303, 0xff030303, 0x0606ffff, 0xff060606)))
  if_aes_subbytes(if_not_vprolb128(M128I_U32(0xff0e0e0e, 0xff0e0e0e, 0x0c0cffff, 0xff0c0c0c)))
  if_not_aes_subbytes(if_vprolb128(M128I_U32(0xff070707, 0xff070707, 0x0e0effff, 0xff0e0e0e)))
  if_not_aes_subbytes(if_not_vprolb128(M128I_U32(0xff060606, 0xff060606, 0x0c0cffff, 0xff0c0c0c)));

static const __m128i_mem sp3033303303303033mask =
  if_aes_subbytes(if_vprolb128(M128I_U32(0x02ff0202, 0x02ff0202, 0xff0505ff, 0x05ff0505)))
  if_aes_subbytes(if_not_vprolb128(M128I_U32(0x04ff0404, 0x04ff0404, 0xff0202ff, 0x0202ff02)))
  if_not_aes_subbytes(if_vprolb128(M128I_U32(0x0aff0a0a, 0x0aff0a0a, 0xff0101ff, 0x01ff0101)))
  if_not_aes_subbytes(if_not_vprolb128(M128I_U32(0x04ff0404, 0x04ff0404, 0xff0a0aff, 0x0aff0a0a)));

static const uint64_t sigma1 =
  U64_U32(0x3BCC908B, 0xA09E667F);

static const uint64_t sigma2 =
  U64_U32(0x4CAA73B2, 0xB67AE858);

static const uint64_t sigma3 =
  U64_U32(0xE94F82BE, 0xC6EF372F);

static const uint64_t sigma4 =
  U64_U32(0xF1D36F1C, 0x54FF53A5);

static const uint64_t sigma5 =
  U64_U32(0xDE682D1D, 0x10E527FA);

static const uint64_t sigma6 =
  U64_U32(0xB3E6C1FD, 0xB05688C2);

#define cmll_sub(n, ctx) &ctx->key_table[n]

static void __camellia_avx_setup128(struct camellia_simd_ctx *ctx, __m128i x0)
{
  /* input:
   *   ctx: subkey storage at key_table(CTX)
   *   x0: key
   */

  __m128i x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15;
  __m128i tmp0;

#define KL128 x0
#define KA128 x2

  vpshufb128_amemld(&bswap128_mask, KL128, KL128);

  if_not_vprolb128(vmovdqa128_memld(&inv_shift_row_and_unpcklbw, x11));
  vmovdqa128_memld(&mask_0f, x13);
  vmovdqa128_memld(&pre_tf_lo_s1, x14);
  vmovdqa128_memld(&pre_tf_hi_s1, x15);

  /*
   * Generate KA
   */
  vpsrldq128(8, KL128, x2);
  vmovdqa128(KL128, x3);
  vpslldq128(8, x3, x3);
  vpsrldq128(8, x3, x3);

  camellia_f(x2, x4, x1,
	     x5, x6, x7, x8,
	     x11, x13, x14, x15, sigma1);
  vpxor128(x4, x3, x3);
  camellia_f(x3, x2, x1,
	     x5, x6, x7, x8,
	     x11, x13, x14, x15, sigma2);
  camellia_f(x2, x3, x1,
	     x5, x6, x7, x8,
	     x11, x13, x14, x15, sigma3);
  vpxor128(x4, x3, x3);
  camellia_f(x3, x4, x1,
	     x5, x6, x7, x8,
	     x11, x13, x14, x15, sigma4);

  vpslldq128(8, x3, x3);
  vpxor128(x4, x2, x2);
  vpsrldq128(8, x3, x3);
  vpslldq128(8, x2, KA128);
  vpor128(x3, KA128, KA128);

  /*
   * Generate subkeys
   */
  vmovdqu128_memst(KA128, cmll_sub(24, ctx));
  vec_rol128(KL128, x3, 15, x15);
  vec_rol128(KA128, x4, 15, x15);
  vec_rol128(KA128, x5, 30, x15);
  vec_rol128(KL128, x6, 45, x15);
  vec_rol128(KA128, x7, 45, x15);
  vec_rol128(KL128, x8, 60, x15);
  vec_rol128(KA128, x9, 60, x15);
  vec_ror128(KL128, x10, 128-77, x15);

  /* absorb kw2 to other subkeys */
  vpslldq128(8, KL128, x15);
  vpsrldq128(8, x15, x15);
  vpxor128(x15, KA128, KA128);
  vpxor128(x15, x3, x3);
  vpxor128(x15, x4, x4);

  /* subl(1) ^= subr(1) & ~subr(9); */
  vpandn128(x15, x5, x13);
  vpslldq128(12, x13, x13);
  vpsrldq128(8, x13, x13);
  vpxor128(x13, x15, x15);
  /* dw = subl(1) & subl(9), subr(1) ^= CAMELLIA_RL1(dw); */
  vpand128(x15, x5, x14);
  vpslld128(1, x14, x11);
  vpsrld128(31, x14, x14);
  vpaddb128(x11, x14, x14);
  vpslldq128(8, x14, x14);
  vpsrldq128(12, x14, x14);
  vpxor128(x14, x15, x15);

  vpxor128(x15, x6, x6);
  vpxor128(x15, x8, x8);
  vpxor128(x15, x9, x9);

  /* subl(1) ^= subr(1) & ~subr(17); */
  vpandn128(x15, x10, x13);
  vpslldq128(12, x13, x13);
  vpsrldq128(8, x13, x13);
  vpxor128(x13, x15, x15);
  /* dw = subl(1) & subl(17), subr(1) ^= CAMELLIA_RL1(dw); */
  vpand128(x15, x10, x14);
  vpslld128(1, x14, x11);
  vpsrld128(31, x14, x14);
  vpaddb128(x11, x14, x14);
  vpslldq128(8, x14, x14);
  vpsrldq128(12, x14, x14);
  vpxor128(x14, x15, x15);

  vpshufd128_0x1b(KL128, KL128);
  vpshufd128_0x1b(KA128, KA128);
  vpshufd128_0x1b(x3, x3);
  vpshufd128_0x1b(x4, x4);
  vpshufd128_0x1b(x5, x5);
  vpshufd128_0x1b(x6, x6);
  vpshufd128_0x1b(x7, x7);
  vpshufd128_0x1b(x8, x8);
  vpshufd128_0x1b(x9, x9);
  vpshufd128_0x1b(x10, x10);

  vmovdqu128_memst(KL128, cmll_sub(0, ctx));
  vpshufd128_0x1b(KL128, KL128);
  vmovdqu128_memst(KA128, cmll_sub(2, ctx));
  vmovdqu128_memst(x3, cmll_sub(4, ctx));
  vmovdqu128_memst(x4, cmll_sub(6, ctx));
  vmovdqu128_memst(x5, cmll_sub(8, ctx));
  vmovdqu128_memst(x6, cmll_sub(10, ctx));
  vpsrldq128(8, x8, x8);
  vmovq128_memst(x7, cmll_sub(12, ctx));
  vmovq128_memst(x8, cmll_sub(13, ctx));
  vmovdqu128_memst(x9, cmll_sub(14, ctx));
  vmovdqu128_memst(x10, cmll_sub(16, ctx));

  vmovdqu128_memld(cmll_sub(24, ctx), KA128);

  vec_ror128(KL128, x3, 128 - 94, x7);
  vec_ror128(KA128, x4, 128 - 94, x7);
  vec_ror128(KL128, x5, 128 - 111, x7);
  vec_ror128(KA128, x6, 128 - 111, x7);

  vpxor128(x15, x3, x3);
  vpxor128(x15, x4, x4);
  vpxor128(x15, x5, x5);
  vpslldq128(8, x15, x15);
  vpxor128(x15, x6, x6);

  /* absorb kw4 to other subkeys */
  vpslldq128(8, x6, x15);
  vpxor128(x15, x5, x5);
  vpxor128(x15, x4, x4);
  vpxor128(x15, x3, x3);

  /* subl(25) ^= subr(25) & ~subr(16); */
  vmovdqu128_memld(cmll_sub(16, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x10);
  vpandn128(x15, x10, x13);
  vpslldq128(4, x13, x13);
  vpxor128(x13, x15, x15);
  /* dw = subl(25) & subl(16), subr(25) ^= CAMELLIA_RL1(dw); */
  vpand128(x15, x10, x14);
  vpslld128(1, x14, x11);
  vpsrld128(31, x14, x14);
  vpaddb128(x11, x14, x14);
  vpsrldq128(12, x14, x14);
  vpslldq128(8, x14, x14);
  vpxor128(x14, x15, x15);

  vpshufd128_0x1b(x3, x3);
  vpshufd128_0x1b(x4, x4);
  vpshufd128_0x1b(x5, x5);
  vpshufd128_0x1b(x6, x6);

  vmovdqu128_memst(x3, cmll_sub(18, ctx));
  vmovdqu128_memst(x4, cmll_sub(20, ctx));
  vmovdqu128_memst(x5, cmll_sub(22, ctx));
  vmovdqu128_memst(x6, cmll_sub(24, ctx));

  vmovdqu128_memld(cmll_sub(14, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x3);
  vmovdqu128_memld(cmll_sub(12, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x4);
  vmovdqu128_memld(cmll_sub(10, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x5);
  vmovdqu128_memld(cmll_sub(8, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x6);

  vpxor128(x15, x3, x3);
  vpxor128(x15, x4, x4);
  vpxor128(x15, x5, x5);

  /* subl(25) ^= subr(25) & ~subr(8); */
  vpandn128(x15, x6, x13);
  vpslldq128(4, x13, x13);
  vpxor128(x13, x15, x15);
  /* dw = subl(25) & subl(8), subr(25) ^= CAMELLIA_RL1(dw); */
  vpand128(x15, x6, x14);
  vpslld128(1, x14, x11);
  vpsrld128(31, x14, x14);
  vpaddb128(x11, x14, x14);
  vpsrldq128(12, x14, x14);
  vpslldq128(8, x14, x14);
  vpxor128(x14, x15, x15);

  vpshufd128_0x1b(x3, x3);
  vpshufd128_0x1b(x4, x4);
  vpshufd128_0x1b(x5, x5);

  vmovdqu128_memst(x3, cmll_sub(14, ctx));
  vmovdqu128_memst(x4, cmll_sub(12, ctx));
  vmovdqu128_memst(x5, cmll_sub(10, ctx));

  vmovdqu128_memld(cmll_sub(6, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x6);
  vmovdqu128_memld(cmll_sub(4, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x4);
  vmovdqu128_memld(cmll_sub(2, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x2);
  vmovdqu128_memld(cmll_sub(0, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x0);

  vpxor128(x15, x6, x6);
  vpxor128(x15, x4, x4);
  vpxor128(x15, x2, x2);
  vpxor128(x15, x0, x0);

  vpshufd128_0x1b(x6, x6);
  vpshufd128_0x1b(x4, x4);
  vpshufd128_0x1b(x2, x2);
  vpshufd128_0x1b(x0, x0);

  vpsrldq128(8, x2, x3);
  vpsrldq128(8, x4, x5);
  vpsrldq128(8, x6, x7);

  /*
   * key XOR is end of F-function.
   */
  vpxor128(x2, x0, x0);
  vpxor128(x4, x2, x2);

  vmovq128_memst(x0, cmll_sub(0, ctx));
  vmovq128_memst(x3, cmll_sub(2, ctx));
  vpxor128(x5, x3, x3);
  vpxor128(x6, x4, x4);
  vpxor128(x7, x5, x5);
  vmovq128_memst(x2, cmll_sub(3, ctx));
  vmovq128_memst(x3, cmll_sub(4, ctx));
  vmovq128_memst(x4, cmll_sub(5, ctx));
  vmovq128_memst(x5, cmll_sub(6, ctx));

  vmovq128_amemld(cmll_sub(7, ctx), x7);
  vmovq128_amemld(cmll_sub(8, ctx), x8);
  vmovq128_amemld(cmll_sub(9, ctx), x9);
  vmovq128_amemld(cmll_sub(10, ctx), x10);
  /* tl = subl(10) ^ (subr(10) & ~subr(8)); */
  vpandn128(x10, x8, x15);
  vpsrldq128(4, x15, x15);
  vpxor128(x15, x10, x0);
  /* dw = tl & subl(8), tr = subr(10) ^ CAMELLIA_RL1(dw); */
  vpand128(x8, x0, x15);
  vpslld128(1, x15, x14);
  vpsrld128(31, x15, x15);
  vpaddb128(x14, x15, x15);
  vpslldq128(12, x15, x15);
  vpsrldq128(8, x15, x15);
  vpxor128(x15, x0, x0);

  vpxor128(x0, x6, x6);
  vmovq128_memst(x6, cmll_sub(7, ctx));

  vmovq128_amemld(cmll_sub(11, ctx), x11);
  vmovq128_amemld(cmll_sub(12, ctx), x12);
  vmovq128_amemld(cmll_sub(13, ctx), x13);
  vmovq128_amemld(cmll_sub(14, ctx), x14);
  vmovq128_amemld(cmll_sub(15, ctx), x15);
  /* tl = subl(7) ^ (subr(7) & ~subr(9)); */
  vpandn128(x7, x9, x1);
  vpsrldq128(4, x1, x1);
  vpxor128(x1, x7, x0);
  /* dw = tl & subl(9), tr = subr(7) ^ CAMELLIA_RL1(dw); */
  vpand128(x9, x0, x1);
  vpslld128(1, x1, x2);
  vpsrld128(31, x1, x1);
  vpaddb128(x2, x1, x1);
  vpslldq128(12, x1, x1);
  vpsrldq128(8, x1, x1);
  vpxor128(x1, x0, x0);

  vpxor128(x11, x0, x0);
  vpxor128(x12, x10, x10);
  vpxor128(x13, x11, x11);
  vpxor128(x14, x12, x12);
  vpxor128(x15, x13, x13);
  vmovq128_memst(x0, cmll_sub(10, ctx));
  vmovq128_memst(x10, cmll_sub(11, ctx));
  vmovq128_memst(x11, cmll_sub(12, ctx));
  vmovq128_memst(x12, cmll_sub(13, ctx));
  vmovq128_memst(x13, cmll_sub(14, ctx));

  vmovq128_amemld(cmll_sub(16, ctx), x6);
  vmovq128_amemld(cmll_sub(17, ctx), x7);
  vmovq128_amemld(cmll_sub(18, ctx), x8);
  vmovq128_amemld(cmll_sub(19, ctx), x9);
  vmovq128_amemld(cmll_sub(20, ctx), x10);
  /* tl = subl(18) ^ (subr(18) & ~subr(16)); */
  vpandn128(x8, x6, x1);
  vpsrldq128(4, x1, x1);
  vpxor128(x1, x8, x0);
  /* dw = tl & subl(16), tr = subr(18) ^ CAMELLIA_RL1(dw); */
  vpand128(x6, x0, x1);
  vpslld128(1, x1, x2);
  vpsrld128(31, x1, x1);
  vpaddb128(x2, x1, x1);
  vpslldq128(12, x1, x1);
  vpsrldq128(8, x1, x1);
  vpxor128(x1, x0, x0);

  vpxor128(x14, x0, x0);
  vmovq128_memst(x0, cmll_sub(15, ctx));

  /* tl = subl(15) ^ (subr(15) & ~subr(17)); */
  vpandn128(x15, x7, x1);
  vpsrldq128(4, x1, x1);
  vpxor128(x1, x15, x0);
  /* dw = tl & subl(17), tr = subr(15) ^ CAMELLIA_RL1(dw); */
  vpand128(x7, x0, x1);
  vpslld128(1, x1, x2);
  vpsrld128(31, x1, x1);
  vpaddb128(x2, x1, x1);
  vpslldq128(12, x1, x1);
  vpsrldq128(8, x1, x1);
  vpxor128(x1, x0, x0);

  vmovq128_amemld(cmll_sub(21, ctx), x1);
  vmovq128_amemld(cmll_sub(22, ctx), x2);
  vmovq128_amemld(cmll_sub(23, ctx), x3);
  vmovq128_amemld(cmll_sub(24, ctx), x4);

  vpxor128(x9, x0, x0);
  vpxor128(x10, x8, x8);
  vpxor128(x1, x9, x9);
  vpxor128(x2, x10, x10);
  vpxor128(x3, x1, x1);
  vpxor128(x4, x3, x3);

  vmovq128_memst(x0, cmll_sub(18, ctx));
  vmovq128_memst(x8, cmll_sub(19, ctx));
  vmovq128_memst(x9, cmll_sub(20, ctx));
  vmovq128_memst(x10, cmll_sub(21, ctx));
  vmovq128_memst(x1, cmll_sub(22, ctx));
  vmovq128_memst(x2, cmll_sub(23, ctx));
  vmovq128_memst(x3, cmll_sub(24, ctx));

#undef KL128
#undef KA128

  /* kw2 and kw4 are unused now. */
  load_zero(tmp0);
  vmovq128_memst(tmp0, cmll_sub(1, ctx));
  vmovq128_memst(tmp0, cmll_sub(25, ctx));
}

static void __camellia_avx_setup256(struct camellia_simd_ctx *ctx, __m128i x0,
				    __m128i x1)
{
  /* input:
   *   ctx: subkey storage at key_table(CTX)
   *   x0, x1: key
   */

  __m128i x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15;
  __m128i tmp0;

#define KL128 x0
#define KR128 x1
#define KA128 x2
#define KB128 x3

  vpshufb128_amemld(&bswap128_mask, KL128, KL128);
  vpshufb128_amemld(&bswap128_mask, KR128, KR128);

  if_not_vprolb128(vmovdqa128_memld(&inv_shift_row_and_unpcklbw, x11));
  vmovdqa128_memld(&mask_0f, x13);
  vmovdqa128_memld(&pre_tf_lo_s1, x14);
  vmovdqa128_memld(&pre_tf_hi_s1, x15);

  /*
   * Generate KA
   */
  vpxor128(KL128, KR128, x3);
  vpsrldq128(8, KR128, x6);
  vpsrldq128(8, x3, x2);
  vpslldq128(8, x3, x3);
  vpsrldq128(8, x3, x3);

  camellia_f(x2, x4, x5,
	     x7, x8, x9, x10,
	     x11, x13, x14, x15, sigma1);
  vpxor128(x4, x3, x3);
  camellia_f(x3, x2, x5,
	     x7, x8, x9, x10,
	     x11, x13, x14, x15, sigma2);
  vpxor128(x6, x2, x2);
  camellia_f(x2, x3, x5,
	     x7, x8, x9, x10,
	     x11, x13, x14, x15, sigma3);
  vpxor128(x4, x3, x3);
  vpxor128(KR128, x3, x3);
  camellia_f(x3, x4, x5,
	     x7, x8, x9, x10,
	     x11, x13, x14, x15, sigma4);

  vpslldq128(8, x3, x3);
  vpxor128(x4, x2, x2);
  vpsrldq128(8, x3, x3);
  vpslldq128(8, x2, KA128);
  vpor128(x3, KA128, KA128);

  /*
   * Generate KB
   */
  vpxor128(KA128, KR128, x3);
  vpsrldq128(8, x3, x4);
  vpslldq128(8, x3, x3);
  vpsrldq128(8, x3, x3);

  camellia_f(x4, x5, x6,
	     x7, x8, x9, x10,
	     x11, x13, x14, x15, sigma5);
  vpxor128(x5, x3, x3);

  camellia_f(x3, x5, x6,
	     x7, x8, x9, x10,
	     x11, x13, x14, x15, sigma6);
  vpslldq128(8, x3, x3);
  vpxor128(x5, x4, x4);
  vpsrldq128(8, x3, x3);
  vpslldq128(8, x4, x4);
  vpor128(x3, x4, KB128);

  /*
   * Generate subkeys
   */
  vmovdqu128_memst(KB128, cmll_sub(32, ctx));
  vec_rol128(KR128, x4, 15, x15);
  vec_rol128(KA128, x5, 15, x15);
  vec_rol128(KR128, x6, 30, x15);
  vec_rol128(KB128, x7, 30, x15);
  vec_rol128(KL128, x8, 45, x15);
  vec_rol128(KA128, x9, 45, x15);
  vec_rol128(KL128, x10, 60, x15);
  vec_rol128(KR128, x11, 60, x15);
  vec_rol128(KB128, x12, 60, x15);

  /* absorb kw2 to other subkeys */
  vpslldq128(8, KL128, x15);
  vpsrldq128(8, x15, x15);
  vpxor128(x15, KB128, KB128);
  vpxor128(x15, x4, x4);
  vpxor128(x15, x5, x5);

  /* subl(1) ^= subr(1) & ~subr(9); */
  vpandn128(x15, x6, x13);
  vpslldq128(12, x13, x13);
  vpsrldq128(8, x13, x13);
  vpxor128(x13, x15, x15);
  /* dw = subl(1) & subl(9), subr(1) ^= CAMELLIA_RL1(dw); */
  vpand128(x15, x6, x14);
  vpslld128(1, x14, x13);
  vpsrld128(31, x14, x14);
  vpaddb128(x13, x14, x14);
  vpslldq128(8, x14, x14);
  vpsrldq128(12, x14, x14);
  vpxor128(x14, x15, x15);

  vpxor128(x15, x7, x7);
  vpxor128(x15, x8, x8);
  vpxor128(x15, x9, x9);

  vpshufd128_0x1b(KL128, KL128);
  vpshufd128_0x1b(KB128, KB128);
  vpshufd128_0x1b(x4, x4);
  vpshufd128_0x1b(x5, x5);
  vpshufd128_0x1b(x6, x6);
  vpshufd128_0x1b(x7, x7);
  vpshufd128_0x1b(x8, x8);
  vpshufd128_0x1b(x9, x9);

  vmovdqu128_memst(KL128, cmll_sub(0, ctx));
  vpshufd128_0x1b(KL128, KL128);
  vmovdqu128_memst(KB128, cmll_sub(2, ctx));
  vmovdqu128_memst(x4, cmll_sub(4, ctx));
  vmovdqu128_memst(x5, cmll_sub(6, ctx));
  vmovdqu128_memst(x6, cmll_sub(8, ctx));
  vmovdqu128_memst(x7, cmll_sub(10, ctx));
  vmovdqu128_memst(x8, cmll_sub(12, ctx));
  vmovdqu128_memst(x9, cmll_sub(14, ctx));

  vmovdqu128_memld(cmll_sub(32, ctx), KB128);

  /* subl(1) ^= subr(1) & ~subr(17); */
  vpandn128(x15, x10, x13);
  vpslldq128(12, x13, x13);
  vpsrldq128(8, x13, x13);
  vpxor128(x13, x15, x15);
  /* dw = subl(1) & subl(17), subr(1) ^= CAMELLIA_RL1(dw); */
  vpand128(x15, x10, x14);
  vpslld128(1, x14, x13);
  vpsrld128(31, x14, x14);
  vpaddb128(x13, x14, x14);
  vpslldq128(8, x14, x14);
  vpsrldq128(12, x14, x14);
  vpxor128(x14, x15, x15);

  vpxor128(x15, x11, x11);
  vpxor128(x15, x12, x12);

  vec_ror128(KL128, x4, 128-77, x14);
  vec_ror128(KA128, x5, 128-77, x14);
  vec_ror128(KR128, x6, 128-94, x14);
  vec_ror128(KA128, x7, 128-94, x14);
  vec_ror128(KL128, x8, 128-111, x14);
  vec_ror128(KB128, x9, 128-111, x14);

  vpxor128(x15, x4, x4);

  vpshufd128_0x1b(x10, x10);
  vpshufd128_0x1b(x11, x11);
  vpshufd128_0x1b(x12, x12);
  vpshufd128_0x1b(x4, x4);

  vmovdqu128_memst(x10, cmll_sub(16, ctx));
  vmovdqu128_memst(x11, cmll_sub(18, ctx));
  vmovdqu128_memst(x12, cmll_sub(20, ctx));
  vmovdqu128_memst(x4, cmll_sub(22, ctx));

  /* subl(1) ^= subr(1) & ~subr(25); */
  vpandn128(x15, x5, x13);
  vpslldq128(12, x13, x13);
  vpsrldq128(8, x13, x13);
  vpxor128(x13, x15, x15);
  /* dw = subl(1) & subl(25), subr(1) ^= CAMELLIA_RL1(dw); */
  vpand128(x15, x5, x14);
  vpslld128(1, x14, x13);
  vpsrld128(31, x14, x14);
  vpaddb128(x13, x14, x14);
  vpslldq128(8, x14, x14);
  vpsrldq128(12, x14, x14);
  vpxor128(x14, x15, x15);

  vpxor128(x15, x6, x6);
  vpxor128(x15, x7, x7);
  vpxor128(x15, x8, x8);
  vpslldq128(8, x15, x15);
  vpxor128(x15, x9, x9);

  /* absorb kw4 to other subkeys */
  vpslldq128(8, x9, x15);
  vpxor128(x15, x8, x8);
  vpxor128(x15, x7, x7);
  vpxor128(x15, x6, x6);

  /* subl(33) ^= subr(33) & ~subr(24); */
  vpandn128(x15, x5, x14);
  vpslldq128(4, x14, x14);
  vpxor128(x14, x15, x15);
  /* dw = subl(33) & subl(24), subr(33) ^= CAMELLIA_RL1(dw); */
  vpand128(x15, x5, x14);
  vpslld128(1, x14, x13);
  vpsrld128(31, x14, x14);
  vpaddb128(x13, x14, x14);
  vpsrldq128(12, x14, x14);
  vpslldq128(8, x14, x14);
  vpxor128(x14, x15, x15);

  vpshufd128_0x1b(x5, x5);
  vpshufd128_0x1b(x6, x6);
  vpshufd128_0x1b(x7, x7);
  vpshufd128_0x1b(x8, x8);
  vpshufd128_0x1b(x9, x9);

  vmovdqu128_memst(x5, cmll_sub(24, ctx));
  vmovdqu128_memst(x6, cmll_sub(26, ctx));
  vmovdqu128_memst(x7, cmll_sub(28, ctx));
  vmovdqu128_memst(x8, cmll_sub(30, ctx));
  vmovdqu128_memst(x9, cmll_sub(32, ctx));

  vmovdqu128_memld(cmll_sub(22, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x0);
  vmovdqu128_memld(cmll_sub(20, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x1);
  vmovdqu128_memld(cmll_sub(18, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x2);
  vmovdqu128_memld(cmll_sub(16, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x3);
  vmovdqu128_memld(cmll_sub(14, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x4);
  vmovdqu128_memld(cmll_sub(12, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x5);
  vmovdqu128_memld(cmll_sub(10, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x6);
  vmovdqu128_memld(cmll_sub(8, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x7);

  vpxor128(x15, x0, x0);
  vpxor128(x15, x1, x1);
  vpxor128(x15, x2, x2);

  /* subl(33) ^= subr(33) & ~subr(24); */
  vpandn128(x15, x3, x14);
  vpslldq128(4, x14, x14);
  vpxor128(x14, x15, x15);
  /* dw = subl(33) & subl(24), subr(33) ^= CAMELLIA_RL1(dw); */
  vpand128(x15, x3, x14);
  vpslld128(1, x14, x13);
  vpsrld128(31, x14, x14);
  vpaddb128(x13, x14, x14);
  vpsrldq128(12, x14, x14);
  vpslldq128(8, x14, x14);
  vpxor128(x14, x15, x15);

  vpxor128(x15, x4, x4);
  vpxor128(x15, x5, x5);
  vpxor128(x15, x6, x6);

  vpshufd128_0x1b(x0, x0);
  vpshufd128_0x1b(x1, x1);
  vpshufd128_0x1b(x2, x2);
  vpshufd128_0x1b(x4, x4);
  vpshufd128_0x1b(x5, x5);
  vpshufd128_0x1b(x6, x6);

  vmovdqu128_memst(x0, cmll_sub(22, ctx));
  vmovdqu128_memst(x1, cmll_sub(20, ctx));
  vmovdqu128_memst(x2, cmll_sub(18, ctx));
  vmovdqu128_memst(x4, cmll_sub(14, ctx));
  vmovdqu128_memst(x5, cmll_sub(12, ctx));
  vmovdqu128_memst(x6, cmll_sub(10, ctx));

  vmovdqu128_memld(cmll_sub(6, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x6);
  vmovdqu128_memld(cmll_sub(4, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x4);
  vmovdqu128_memld(cmll_sub(2, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x2);
  vmovdqu128_memld(cmll_sub(0, ctx), tmp0);
  vpshufd128_0x1b(tmp0, x0);

  /* subl(33) ^= subr(33) & ~subr(24); */
  vpandn128(x15, x7, x14);
  vpslldq128(4, x14, x14);
  vpxor128(x14, x15, x15);
  /* dw = subl(33) & subl(24), subr(33) ^= CAMELLIA_RL1(dw); */
  vpand128(x15, x7, x14);
  vpslld128(1, x14, x13);
  vpsrld128(31, x14, x14);
  vpaddb128(x13, x14, x14);
  vpsrldq128(12, x14, x14);
  vpslldq128(8, x14, x14);
  vpxor128(x14, x15, x15);

  vpxor128(x15, x6, x6);
  vpxor128(x15, x4, x4);
  vpxor128(x15, x2, x2);
  vpxor128(x15, x0, x0);

  vpshufd128_0x1b(x6, x6);
  vpshufd128_0x1b(x4, x4);
  vpshufd128_0x1b(x2, x2);
  vpshufd128_0x1b(x0, x0);

  vpsrldq128(8, x2, x3);
  vpsrldq128(8, x4, x5);
  vpsrldq128(8, x6, x7);

  /*
    * key XOR is end of F-function.
    */
  vpxor128(x2, x0, x0);
  vpxor128(x4, x2, x2);

  vmovq128_memst(x0, cmll_sub(0, ctx));
  vmovq128_memst(x3, cmll_sub(2, ctx));
  vpxor128(x5, x3, x3);
  vpxor128(x6, x4, x4);
  vpxor128(x7, x5, x5);
  vmovq128_memst(x2, cmll_sub(3, ctx));
  vmovq128_memst(x3, cmll_sub(4, ctx));
  vmovq128_memst(x4, cmll_sub(5, ctx));
  vmovq128_memst(x5, cmll_sub(6, ctx));

  vmovq128_amemld(cmll_sub(7, ctx), x7);
  vmovq128_amemld(cmll_sub(8, ctx), x8);
  vmovq128_amemld(cmll_sub(9, ctx), x9);
  vmovq128_amemld(cmll_sub(10, ctx), x10);
  /* tl = subl(10) ^ (subr(10) & ~subr(8)); */
  vpandn128(x10, x8, x15);
  vpsrldq128(4, x15, x15);
  vpxor128(x15, x10, x0);
  /* dw = tl & subl(8), tr = subr(10) ^ CAMELLIA_RL1(dw); */
  vpand128(x8, x0, x15);
  vpslld128(1, x15, x14);
  vpsrld128(31, x15, x15);
  vpaddb128(x14, x15, x15);
  vpslldq128(12, x15, x15);
  vpsrldq128(8, x15, x15);
  vpxor128(x15, x0, x0);

  vpxor128(x0, x6, x6);
  vmovq128_memst(x6, cmll_sub(7, ctx));

  vmovq128_amemld(cmll_sub(11, ctx), x11);
  vmovq128_amemld(cmll_sub(12, ctx), x12);
  vmovq128_amemld(cmll_sub(13, ctx), x13);
  vmovq128_amemld(cmll_sub(14, ctx), x14);
  vmovq128_amemld(cmll_sub(15, ctx), x15);
  /* tl = subl(7) ^ (subr(7) & ~subr(9)); */
  vpandn128(x7, x9, x1);
  vpsrldq128(4, x1, x1);
  vpxor128(x1, x7, x0);
  /* dw = tl & subl(9), tr = subr(7) ^ CAMELLIA_RL1(dw); */
  vpand128(x9, x0, x1);
  vpslld128(1, x1, x2);
  vpsrld128(31, x1, x1);
  vpaddb128(x2, x1, x1);
  vpslldq128(12, x1, x1);
  vpsrldq128(8, x1, x1);
  vpxor128(x1, x0, x0);

  vpxor128(x11, x0, x0);
  vpxor128(x12, x10, x10);
  vpxor128(x13, x11, x11);
  vpxor128(x14, x12, x12);
  vpxor128(x15, x13, x13);
  vmovq128_memst(x0, cmll_sub(10, ctx));
  vmovq128_memst(x10, cmll_sub(11, ctx));
  vmovq128_memst(x11, cmll_sub(12, ctx));
  vmovq128_memst(x12, cmll_sub(13, ctx));
  vmovq128_memst(x13, cmll_sub(14, ctx));

  vmovq128_amemld(cmll_sub(16, ctx), x6);
  vmovq128_amemld(cmll_sub(17, ctx), x7);
  vmovq128_amemld(cmll_sub(18, ctx), x8);
  vmovq128_amemld(cmll_sub(19, ctx), x9);
  vmovq128_amemld(cmll_sub(20, ctx), x10);
  /* tl = subl(18) ^ (subr(18) & ~subr(16)); */
  vpandn128(x8, x6, x1);
  vpsrldq128(4, x1, x1);
  vpxor128(x1, x8, x0);
  /* dw = tl & subl(16), tr = subr(18) ^ CAMELLIA_RL1(dw); */
  vpand128(x6, x0, x1);
  vpslld128(1, x1, x2);
  vpsrld128(31, x1, x1);
  vpaddb128(x2, x1, x1);
  vpslldq128(12, x1, x1);
  vpsrldq128(8, x1, x1);
  vpxor128(x1, x0, x0);

  vpxor128(x14, x0, x0);
  vmovq128_memst(x0, cmll_sub(15, ctx));

  /* tl = subl(15) ^ (subr(15) & ~subr(17)); */
  vpandn128(x15, x7, x1);
  vpsrldq128(4, x1, x1);
  vpxor128(x1, x15, x0);
  /* dw = tl & subl(17), tr = subr(15) ^ CAMELLIA_RL1(dw); */
  vpand128(x7, x0, x1);
  vpslld128(1, x1, x2);
  vpsrld128(31, x1, x1);
  vpaddb128(x2, x1, x1);
  vpslldq128(12, x1, x1);
  vpsrldq128(8, x1, x1);
  vpxor128(x1, x0, x0);

  vmovq128_amemld(cmll_sub(21, ctx), x1);
  vmovq128_amemld(cmll_sub(22, ctx), x2);
  vmovq128_amemld(cmll_sub(23, ctx), x3);
  vmovq128_amemld(cmll_sub(24, ctx), x4);

  vpxor128(x9, x0, x0);
  vpxor128(x10, x8, x8);
  vpxor128(x1, x9, x9);
  vpxor128(x2, x10, x10);
  vpxor128(x3, x1, x1);

  vmovq128_memst(x0, cmll_sub(18, ctx));
  vmovq128_memst(x8, cmll_sub(19, ctx));
  vmovq128_memst(x9, cmll_sub(20, ctx));
  vmovq128_memst(x10, cmll_sub(21, ctx));
  vmovq128_memst(x1, cmll_sub(22, ctx));

  vmovq128_amemld(cmll_sub(25, ctx), x5);
  vmovq128_amemld(cmll_sub(26, ctx), x6);
  vmovq128_amemld(cmll_sub(27, ctx), x7);
  vmovq128_amemld(cmll_sub(28, ctx), x8);
  vmovq128_amemld(cmll_sub(29, ctx), x9);
  vmovq128_amemld(cmll_sub(30, ctx), x10);
  vmovq128_amemld(cmll_sub(31, ctx), x11);
  vmovq128_amemld(cmll_sub(32, ctx), x12);

  /* tl = subl(26) ^ (subr(26) & ~subr(24)); */
  vpandn128(x6, x4, x15);
  vpsrldq128(4, x15, x15);
  vpxor128(x15, x6, x0);
  /* dw = tl & subl(26), tr = subr(24) ^ CAMELLIA_RL1(dw); */
  vpand128(x4, x0, x15);
  vpslld128(1, x15, x14);
  vpsrld128(31, x15, x15);
  vpaddb128(x14, x15, x15);
  vpslldq128(12, x15, x15);
  vpsrldq128(8, x15, x15);
  vpxor128(x15, x0, x0);

  vpxor128(x0, x2, x2);
  vmovq128_memst(x2, cmll_sub(23, ctx));

  /* tl = subl(23) ^ (subr(23) &  ~subr(25)); */
  vpandn128(x3, x5, x15);
  vpsrldq128(4, x15, x15);
  vpxor128(x15, x3, x0);
  /* dw = tl & subl(26), tr = subr(24) ^ CAMELLIA_RL1(dw); */
  vpand128(x5, x0, x15);
  vpslld128(1, x15, x14);
  vpsrld128(31, x15, x15);
  vpaddb128(x14, x15, x15);
  vpslldq128(12, x15, x15);
  vpsrldq128(8, x15, x15);
  vpxor128(x15, x0, x0);

  vpxor128(x7, x0, x0);
  vpxor128(x8, x6, x6);
  vpxor128(x9, x7, x7);
  vpxor128(x10, x8, x8);
  vpxor128(x11, x9, x9);
  vpxor128(x12, x11, x11);

  vmovq128_memst(x0, cmll_sub(26, ctx));
  vmovq128_memst(x6, cmll_sub(27, ctx));
  vmovq128_memst(x7, cmll_sub(28, ctx));
  vmovq128_memst(x8, cmll_sub(29, ctx));
  vmovq128_memst(x9, cmll_sub(30, ctx));
  vmovq128_memst(x10, cmll_sub(31, ctx));
  vmovq128_memst(x11, cmll_sub(32, ctx));

#undef KL128
#undef KR128
#undef KA128
#undef KB128

  /* kw2 and kw4 are unused now. */
  load_zero(tmp0);
  vmovq128_memst(tmp0, cmll_sub(1, ctx));
  vmovq128_memst(tmp0, cmll_sub(33, ctx));
}

int camellia_keysetup_simd128(struct camellia_simd_ctx *ctx, const void *vkey,
			      unsigned int keylen)
{
  const char *key = vkey;

  /* input:
   *   ctx: subkey storage at key_table(CTX)
   *   key: input key buffer
   *   keylen: key length in bytes
   */

  static const __m128i_mem negx2 = { -1, -1 };
  __m128i x0, x1, x2;

  switch (keylen) {
    default:
      return -1; /* Unsupported key length! */

    case 16:
      vmovdqu128_memld(key, x0);
      __camellia_avx_setup128(ctx, x0);
      ctx->key_length = keylen;
      return 0;

    case 24:
      vmovdqu128_memld(key, x0);
      vmovq128(*(uint64_unaligned_t *)(key + 16), x1);

      vmovdqa128_memld(&negx2, x2);
      vpxor128(x1, x2, x2);
      vpslldq128(8, x2, x2);
      vpor128(x2, x1, x1);
      break;

    case 32:
      vmovdqu128_memld(key, x0);
      vmovdqu128_memld(key + 16, x1);
      break;
  }

  __camellia_avx_setup256(ctx, x0, x1);
  ctx->key_length = keylen;
  return 0;
}
