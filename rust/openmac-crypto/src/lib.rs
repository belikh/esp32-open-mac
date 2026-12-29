#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]

#[allow(non_camel_case_types, non_snake_case, non_upper_case_globals, dead_code, clippy::all)]
mod sys {
    include!(concat!(env!("OUT_DIR"), "/mbedtls_bindings.rs"));
}

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr;
use sys::*;

const RS_CRYPTO_OK: i32 = 0;
const RS_CRYPTO_ERR_ARG: i32 = -1;
const RS_CRYPTO_ERR_INTERNAL: i32 = -2;
const RS_CRYPTO_ERR_AUTH: i32 = -3;

unsafe fn load_p256_point(
    grp: *const mbedtls_ecp_group,
    pt: *mut mbedtls_ecp_point,
    xy: *const u8,
) -> i32 {
    if grp.is_null() || pt.is_null() || xy.is_null() {
        return -1;
    }
    let mut buf = [0u8; 65];
    buf[0] = 0x04;
    ptr::copy_nonoverlapping(xy, buf.as_mut_ptr().add(1), 64);
    if mbedtls_ecp_point_read_binary(grp, pt, buf.as_ptr(), buf.len()) != 0 {
        return -1;
    }
    if mbedtls_ecp_check_pubkey(grp, pt) != 0 {
        return -1;
    }
    0
}

unsafe fn store_p256_point(
    grp: *const mbedtls_ecp_group,
    pt: *const mbedtls_ecp_point,
    out_xy: *mut u8,
) -> i32 {
    if grp.is_null() || pt.is_null() || out_xy.is_null() || mbedtls_ecp_is_zero(pt as *mut _) != 0 {
        return -1;
    }
    let mut buf = [0u8; 65];
    let mut olen: usize = 0;
    if mbedtls_ecp_point_write_binary(
        grp,
        pt,
        MBEDTLS_ECP_PF_UNCOMPRESSED as core::ffi::c_int,
        &mut olen,
        buf.as_mut_ptr(),
        buf.len(),
    ) != 0
        || olen != 65
        || buf[0] != 0x04
    {
        return -1;
    }
    ptr::copy_nonoverlapping(buf.as_ptr().add(1), out_xy, 64);
    0
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_fill_random(out: *mut u8, len: usize) -> i32 {
    if len == 0 {
        return RS_CRYPTO_OK;
    }
    if out.is_null() {
        return RS_CRYPTO_ERR_ARG;
    }

    const PERS: &[u8] = b"openmac-rs";
    let mut entropy = MaybeUninit::<mbedtls_entropy_context>::uninit();
    let mut ctr_drbg = MaybeUninit::<mbedtls_ctr_drbg_context>::uninit();
    mbedtls_entropy_init(entropy.as_mut_ptr());
    mbedtls_ctr_drbg_init(ctr_drbg.as_mut_ptr());

    let mut rc = RS_CRYPTO_ERR_INTERNAL;
    if mbedtls_ctr_drbg_seed(
        ctr_drbg.as_mut_ptr(),
        Some(mbedtls_entropy_func),
        entropy.as_mut_ptr() as *mut c_void,
        PERS.as_ptr(),
        PERS.len(),
    ) == 0
    {
        let mut offset = 0usize;
        let max_req = MBEDTLS_CTR_DRBG_MAX_REQUEST as usize;
        let mut ok = true;
        while offset < len {
            let chunk = (len - offset).min(max_req);
            if mbedtls_ctr_drbg_random(
                ctr_drbg.as_mut_ptr() as *mut c_void,
                out.add(offset),
                chunk,
            ) != 0
            {
                ok = false;
                break;
            }
            offset += chunk;
        }
        if ok {
            rc = RS_CRYPTO_OK;
        }
    }

    mbedtls_ctr_drbg_free(ctr_drbg.as_mut_ptr());
    mbedtls_entropy_free(entropy.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_sha256_vec(
    num_elem: usize,
    addr: *const *const u8,
    len: *const usize,
    out: *mut u8,
) -> i32 {
    if out.is_null() || (num_elem > 0 && (addr.is_null() || len.is_null())) {
        return RS_CRYPTO_ERR_ARG;
    }

    let mut ctx = MaybeUninit::<mbedtls_sha256_context>::uninit();
    mbedtls_sha256_init(ctx.as_mut_ptr());
    let mut rc = RS_CRYPTO_ERR_INTERNAL;

    if mbedtls_sha256_starts(ctx.as_mut_ptr(), 0) == 0 {
        let mut ok = true;
        for i in 0..num_elem {
            let l = *len.add(i);
            if l > 0 {
                let p = *addr.add(i);
                if p.is_null() {
                    rc = RS_CRYPTO_ERR_ARG;
                    ok = false;
                    break;
                }
                if mbedtls_sha256_update(ctx.as_mut_ptr(), p, l) != 0 {
                    ok = false;
                    break;
                }
            }
        }
        if ok && mbedtls_sha256_finish(ctx.as_mut_ptr(), out) == 0 {
            rc = RS_CRYPTO_OK;
        }
    }

    mbedtls_sha256_free(ctx.as_mut_ptr());
    rc
}

unsafe fn hmac_vec_common(
    md_type: mbedtls_md_type_t,
    key: *const u8,
    key_len: usize,
    num_elem: usize,
    addr: *const *const u8,
    len: *const usize,
    out: *mut u8,
) -> i32 {
    if out.is_null()
        || (key.is_null() && key_len > 0)
        || (num_elem > 0 && (addr.is_null() || len.is_null()))
    {
        return RS_CRYPTO_ERR_ARG;
    }
    let md_info = mbedtls_md_info_from_type(md_type);
    if md_info.is_null() {
        return RS_CRYPTO_ERR_INTERNAL;
    }

    static EMPTY_KEY: [u8; 1] = [0];
    let k = if key.is_null() { EMPTY_KEY.as_ptr() } else { key };

    let mut md = MaybeUninit::<mbedtls_md_context_t>::uninit();
    mbedtls_md_init(md.as_mut_ptr());
    let mut rc = RS_CRYPTO_ERR_INTERNAL;

    if mbedtls_md_setup(md.as_mut_ptr(), md_info, 1) == 0
        && mbedtls_md_hmac_starts(md.as_mut_ptr(), k, key_len) == 0
    {
        let mut ok = true;
        for i in 0..num_elem {
            let l = *len.add(i);
            if l > 0 {
                let p = *addr.add(i);
                if p.is_null() {
                    rc = RS_CRYPTO_ERR_ARG;
                    ok = false;
                    break;
                }
                if mbedtls_md_hmac_update(md.as_mut_ptr(), p, l) != 0 {
                    ok = false;
                    break;
                }
            }
        }
        if ok && mbedtls_md_hmac_finish(md.as_mut_ptr(), out) == 0 {
            rc = RS_CRYPTO_OK;
        }
    }

    mbedtls_md_free(md.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_hmac_sha256_vec(
    key: *const u8,
    key_len: usize,
    num_elem: usize,
    addr: *const *const u8,
    len: *const usize,
    out: *mut u8,
) -> i32 {
    hmac_vec_common(
        mbedtls_md_type_t_MBEDTLS_MD_SHA256,
        key,
        key_len,
        num_elem,
        addr,
        len,
        out,
    )
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_hmac_sha1_vec(
    key: *const u8,
    key_len: usize,
    num_elem: usize,
    addr: *const *const u8,
    len: *const usize,
    out: *mut u8,
) -> i32 {
    hmac_vec_common(
        mbedtls_md_type_t_MBEDTLS_MD_SHA1,
        key,
        key_len,
        num_elem,
        addr,
        len,
        out,
    )
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_pbkdf2_hmac_sha1(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    iterations: u32,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    if (password.is_null() && password_len > 0)
        || (salt.is_null() && salt_len > 0)
        || (out.is_null() && out_len > 0)
        || iterations == 0
    {
        return RS_CRYPTO_ERR_ARG;
    }
    if out_len == 0 {
        return RS_CRYPTO_OK;
    }

    static EMPTY: [u8; 1] = [0];
    let pw = if password.is_null() { EMPTY.as_ptr() } else { password };
    let sl = if salt.is_null() { EMPTY.as_ptr() } else { salt };

    if mbedtls_pkcs5_pbkdf2_hmac_ext(
        mbedtls_md_type_t_MBEDTLS_MD_SHA1,
        pw,
        password_len,
        sl,
        salt_len,
        iterations as core::ffi::c_uint,
        out_len as u32,
        out,
    ) != 0
    {
        return RS_CRYPTO_ERR_INTERNAL;
    }
    RS_CRYPTO_OK
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_aes_cmac_128_vec(
    key: *const u8,
    num_elem: usize,
    addr: *const *const u8,
    len: *const usize,
    mac: *mut u8,
) -> i32 {
    if key.is_null() || mac.is_null() || (num_elem > 0 && (addr.is_null() || len.is_null())) {
        return RS_CRYPTO_ERR_ARG;
    }
    let cipher_info = mbedtls_cipher_info_from_type(mbedtls_cipher_type_t_MBEDTLS_CIPHER_AES_128_ECB);
    if cipher_info.is_null() {
        return RS_CRYPTO_ERR_INTERNAL;
    }

    let mut ctx = MaybeUninit::<mbedtls_cipher_context_t>::uninit();
    mbedtls_cipher_init(ctx.as_mut_ptr());
    let mut rc = RS_CRYPTO_ERR_INTERNAL;

    if mbedtls_cipher_setup(ctx.as_mut_ptr(), cipher_info) == 0
        && mbedtls_cipher_cmac_starts(ctx.as_mut_ptr(), key, 128) == 0
    {
        let mut ok = true;
        for i in 0..num_elem {
            let l = *len.add(i);
            if l > 0 {
                let p = *addr.add(i);
                if p.is_null() {
                    rc = RS_CRYPTO_ERR_ARG;
                    ok = false;
                    break;
                }
                if mbedtls_cipher_cmac_update(ctx.as_mut_ptr(), p, l) != 0 {
                    ok = false;
                    break;
                }
            }
        }
        if ok && mbedtls_cipher_cmac_finish(ctx.as_mut_ptr(), mac) == 0 {
            rc = RS_CRYPTO_OK;
        }
    }

    mbedtls_cipher_free(ctx.as_mut_ptr());
    rc
}

// ---------------------------------------------------------------------------
// Pure-Rust, zero-alloc, zero-lock 4-T-table AES-128-CCM (RFC 3610)
// ---------------------------------------------------------------------------

const SBOX_INIT: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const fn gf_xtime(x: u8) -> u8 {
    let shifted = (x as u16) << 1;
    if (x & 0x80) != 0 {
        (shifted ^ 0x1b) as u8
    } else {
        shifted as u8
    }
}

const fn build_te(rot_bytes: u32) -> [u32; 256] {
    let mut tbl = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let s = SBOX_INIT[i];
        let s2 = gf_xtime(s);
        let s3 = s2 ^ s;
        let w = ((s2 as u32) << 24) | ((s as u32) << 16) | ((s as u32) << 8) | (s3 as u32);
        tbl[i] = w.rotate_right(rot_bytes * 8);
        i += 1;
    }
    tbl
}

// Keep the S-box and all four 1 KiB T-tables in internal DRAM on Xtensa so
// AES-128-CCM rounds never contend with PSRAM `MacRuntime` accesses over the
// shared MSPI Flash/PSRAM bus.
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static AES_SBOX: [u8; 256] = SBOX_INIT;
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static TE0: [u32; 256] = build_te(0);
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static TE1: [u32; 256] = build_te(1);
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static TE2: [u32; 256] = build_te(2);
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static TE3: [u32; 256] = build_te(3);

const AES_RCON: [u32; 10] = [
    0x0100_0000,
    0x0200_0000,
    0x0400_0000,
    0x0800_0000,
    0x1000_0000,
    0x2000_0000,
    0x4000_0000,
    0x8000_0000,
    0x1b00_0000,
    0x3600_0000,
];

#[inline(always)]
fn volatile_zeroize_u8(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { ptr::write_volatile(b, 0) };
    }
}

#[inline(always)]
fn volatile_zeroize_u32(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        unsafe { ptr::write_volatile(w, 0) };
    }
}

#[inline]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
fn aes128_expand_key(key: &[u8; 16], rk: &mut [u32; 44]) {
    rk[0] = u32::from_be_bytes([key[0], key[1], key[2], key[3]]);
    rk[1] = u32::from_be_bytes([key[4], key[5], key[6], key[7]]);
    rk[2] = u32::from_be_bytes([key[8], key[9], key[10], key[11]]);
    rk[3] = u32::from_be_bytes([key[12], key[13], key[14], key[15]]);

    for i in 0..10 {
        let prev = rk[4 * i + 3];
        let sub_rot = ((AES_SBOX[((prev >> 16) & 0xff) as usize] as u32) << 24)
            | ((AES_SBOX[((prev >> 8) & 0xff) as usize] as u32) << 16)
            | ((AES_SBOX[(prev & 0xff) as usize] as u32) << 8)
            | (AES_SBOX[(prev >> 24) as usize] as u32);
        let k0 = rk[4 * i] ^ sub_rot ^ AES_RCON[i];
        let k1 = rk[4 * i + 1] ^ k0;
        let k2 = rk[4 * i + 2] ^ k1;
        let k3 = rk[4 * i + 3] ^ k2;
        rk[4 * i + 4] = k0;
        rk[4 * i + 5] = k1;
        rk[4 * i + 6] = k2;
        rk[4 * i + 7] = k3;
    }
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
fn aes128_encrypt_block(rk: &[u32; 44], input: &[u8; 16]) -> [u8; 16] {
    let mut s0 = u32::from_be_bytes([input[0], input[1], input[2], input[3]]) ^ rk[0];
    let mut s1 = u32::from_be_bytes([input[4], input[5], input[6], input[7]]) ^ rk[1];
    let mut s2 = u32::from_be_bytes([input[8], input[9], input[10], input[11]]) ^ rk[2];
    let mut s3 = u32::from_be_bytes([input[12], input[13], input[14], input[15]]) ^ rk[3];

    // Rounds 1-9 unrolled with unchecked T-table indexing: every index is
    // masked to 8 bits, so the bounds check is provably dead weight on the
    // in-order xtensa core.
    macro_rules! aes_round {
        ($k:expr) => {{
            let t0 = unsafe {
                *TE0.get_unchecked((s0 >> 24) as usize)
                    ^ *TE1.get_unchecked(((s1 >> 16) & 0xff) as usize)
                    ^ *TE2.get_unchecked(((s2 >> 8) & 0xff) as usize)
                    ^ *TE3.get_unchecked((s3 & 0xff) as usize)
                    ^ rk[$k]
            };
            let t1 = unsafe {
                *TE0.get_unchecked((s1 >> 24) as usize)
                    ^ *TE1.get_unchecked(((s2 >> 16) & 0xff) as usize)
                    ^ *TE2.get_unchecked(((s3 >> 8) & 0xff) as usize)
                    ^ *TE3.get_unchecked((s0 & 0xff) as usize)
                    ^ rk[$k + 1]
            };
            let t2 = unsafe {
                *TE0.get_unchecked((s2 >> 24) as usize)
                    ^ *TE1.get_unchecked(((s3 >> 16) & 0xff) as usize)
                    ^ *TE2.get_unchecked(((s0 >> 8) & 0xff) as usize)
                    ^ *TE3.get_unchecked((s1 & 0xff) as usize)
                    ^ rk[$k + 2]
            };
            let t3 = unsafe {
                *TE0.get_unchecked((s3 >> 24) as usize)
                    ^ *TE1.get_unchecked(((s0 >> 16) & 0xff) as usize)
                    ^ *TE2.get_unchecked(((s1 >> 8) & 0xff) as usize)
                    ^ *TE3.get_unchecked((s2 & 0xff) as usize)
                    ^ rk[$k + 3]
            };
            s0 = t0;
            s1 = t1;
            s2 = t2;
            s3 = t3;
        }};
    }
    aes_round!(4);
    aes_round!(8);
    aes_round!(12);
    aes_round!(16);
    aes_round!(20);
    aes_round!(24);
    aes_round!(28);
    aes_round!(32);
    aes_round!(36);

    let o0 = (((AES_SBOX[(s0 >> 24) as usize] as u32) << 24)
        | ((AES_SBOX[((s1 >> 16) & 0xff) as usize] as u32) << 16)
        | ((AES_SBOX[((s2 >> 8) & 0xff) as usize] as u32) << 8)
        | (AES_SBOX[(s3 & 0xff) as usize] as u32))
        ^ rk[40];
    let o1 = (((AES_SBOX[(s1 >> 24) as usize] as u32) << 24)
        | ((AES_SBOX[((s2 >> 16) & 0xff) as usize] as u32) << 16)
        | ((AES_SBOX[((s3 >> 8) & 0xff) as usize] as u32) << 8)
        | (AES_SBOX[(s0 & 0xff) as usize] as u32))
        ^ rk[41];
    let o2 = (((AES_SBOX[(s2 >> 24) as usize] as u32) << 24)
        | ((AES_SBOX[((s3 >> 16) & 0xff) as usize] as u32) << 16)
        | ((AES_SBOX[((s0 >> 8) & 0xff) as usize] as u32) << 8)
        | (AES_SBOX[(s1 & 0xff) as usize] as u32))
        ^ rk[42];
    let o3 = (((AES_SBOX[(s3 >> 24) as usize] as u32) << 24)
        | ((AES_SBOX[((s0 >> 16) & 0xff) as usize] as u32) << 16)
        | ((AES_SBOX[((s1 >> 8) & 0xff) as usize] as u32) << 8)
        | (AES_SBOX[(s2 & 0xff) as usize] as u32))
        ^ rk[43];

    let b0 = o0.to_be_bytes();
    let b1 = o1.to_be_bytes();
    let b2 = o2.to_be_bytes();
    let b3 = o3.to_be_bytes();
    [
        b0[0], b0[1], b0[2], b0[3], b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b2[2], b2[3], b3[0],
        b3[1], b3[2], b3[3],
    ]
}

#[inline]
fn ccm_validate_params(nonce_len: usize, tag_len: usize, msg_len: usize) -> Option<usize> {
    if !(7..=13).contains(&nonce_len) {
        return None;
    }
    if !(4..=16).contains(&tag_len) || (tag_len & 1) != 0 {
        return None;
    }
    let l = 15 - nonce_len;
    if l < 8 && ((msg_len as u64) >> (8 * l)) != 0 {
        return None;
    }
    Some(l)
}

#[inline]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
fn ccm_init_mac_and_s0(
    rk: &[u32; 44],
    nonce: &[u8],
    aad: &[u8],
    msg_len: usize,
    tag_len: usize,
    l: usize,
    ctr_blk: &mut [u8; 16],
    s0: &mut [u8; 16],
) -> [u8; 16] {
    let nonce_len = nonce.len();
    let mut b0 = [0u8; 16];
    let has_aad = if !aad.is_empty() { 1u8 } else { 0u8 };
    let m_prime = ((tag_len - 2) / 2) as u8;
    let l_prime = (l - 1) as u8;
    b0[0] = (has_aad << 6) | (m_prime << 3) | l_prime;
    b0[1..1 + nonce_len].copy_from_slice(nonce);
    let mut q = msg_len as u64;
    for idx in (16 - l..16).rev() {
        b0[idx] = (q & 0xff) as u8;
        q >>= 8;
    }

    let mut mac = aes128_encrypt_block(rk, &b0);

    if !aad.is_empty() {
        let mut hdr = [0u8; 10];
        let hdr_len = if aad.len() < 0xFF00 {
            hdr[0] = (aad.len() >> 8) as u8;
            hdr[1] = (aad.len() & 0xff) as u8;
            2
        } else if (aad.len() as u64) <= 0xFFFF_FFFF {
            let len32 = (aad.len() as u32).to_be_bytes();
            hdr[0] = 0xFF;
            hdr[1] = 0xFE;
            hdr[2..6].copy_from_slice(&len32);
            6
        } else {
            let len64 = (aad.len() as u64).to_be_bytes();
            hdr[0] = 0xFF;
            hdr[1] = 0xFF;
            hdr[2..10].copy_from_slice(&len64);
            10
        };

        let mut pos = 0usize;
        for &b in &hdr[..hdr_len] {
            mac[pos] ^= b;
            pos += 1;
        }
        for &b in aad {
            mac[pos] ^= b;
            pos += 1;
            if pos == 16 {
                mac = aes128_encrypt_block(rk, &mac);
                pos = 0;
            }
        }
        if pos > 0 {
            mac = aes128_encrypt_block(rk, &mac);
        }
    }

    *ctr_blk = [0u8; 16];
    ctr_blk[0] = l_prime;
    ctr_blk[1..1 + nonce_len].copy_from_slice(nonce);
    *s0 = aes128_encrypt_block(rk, ctr_blk);

    mac
}

/// 16-byte stack buffer with u32 alignment so the CCM payload loops can XOR
/// state as words instead of bytes (byte-position preserving on any
/// endianness, because both operands and the result share one interpretation).
#[repr(C, align(4))]
struct Aligned16([u8; 16]);

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
fn ccm_inc_counter(ctr_blk: &mut [u8; 16], l: usize) {
    for idx in (16 - l..16).rev() {
        let (v, carry) = ctr_blk[idx].overflowing_add(1);
        ctr_blk[idx] = v;
        if !carry {
            break;
        }
    }
}

#[cfg(target_arch = "xtensa")]
unsafe fn ccm_encrypt_with_idf(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    plain: *const u8,
    plain_len: usize,
    cipher_out: *mut u8,
    tag_out: *mut u8,
    tag_len: usize,
) -> i32 {
    // ESP-IDF's MBEDTLS_AES_ALT routes these CCM AES blocks through the
    // ESP32/ESP32-S3 AES peripheral when CONFIG_MBEDTLS_HARDWARE_AES is set.
    let mut ctx = MaybeUninit::<mbedtls_ccm_context>::uninit();
    mbedtls_ccm_init(ctx.as_mut_ptr());
    let mut rc = mbedtls_ccm_setkey(
        ctx.as_mut_ptr(),
        mbedtls_cipher_id_t_MBEDTLS_CIPHER_ID_AES,
        key,
        128,
    );
    if rc == 0 {
        rc = mbedtls_ccm_encrypt_and_tag(
            ctx.as_mut_ptr(),
            plain_len,
            nonce,
            nonce_len,
            aad,
            aad_len,
            plain,
            cipher_out,
            tag_out,
            tag_len,
        );
    }
    mbedtls_ccm_free(ctx.as_mut_ptr());
    if rc == 0 {
        RS_CRYPTO_OK
    } else {
        RS_CRYPTO_ERR_INTERNAL
    }
}

#[cfg(target_arch = "xtensa")]
unsafe fn ccm_decrypt_with_idf(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    cipher: *const u8,
    cipher_len: usize,
    tag: *const u8,
    tag_len: usize,
    plain_out: *mut u8,
) -> i32 {
    let mut ctx = MaybeUninit::<mbedtls_ccm_context>::uninit();
    mbedtls_ccm_init(ctx.as_mut_ptr());
    let mut rc = mbedtls_ccm_setkey(
        ctx.as_mut_ptr(),
        mbedtls_cipher_id_t_MBEDTLS_CIPHER_ID_AES,
        key,
        128,
    );
    if rc == 0 {
        rc = mbedtls_ccm_auth_decrypt(
            ctx.as_mut_ptr(),
            cipher_len,
            nonce,
            nonce_len,
            aad,
            aad_len,
            cipher,
            plain_out,
            tag,
            tag_len,
        );
    }
    mbedtls_ccm_free(ctx.as_mut_ptr());
    if rc == 0 {
        RS_CRYPTO_OK
    } else if rc == MBEDTLS_ERR_CCM_AUTH_FAILED {
        RS_CRYPTO_ERR_AUTH
    } else {
        RS_CRYPTO_ERR_INTERNAL
    }
}

#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rs_crypto_aes_ccm_encrypt(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    plain: *const u8,
    plain_len: usize,
    cipher_out: *mut u8,
    tag_out: *mut u8,
    tag_len: usize,
) -> i32 {
    if key.is_null()
        || nonce.is_null()
        || tag_out.is_null()
        || (aad_len > 0 && aad.is_null())
        || (plain_len > 0 && (plain.is_null() || cipher_out.is_null()))
    {
        return RS_CRYPTO_ERR_ARG;
    }
    let Some(l) = ccm_validate_params(nonce_len, tag_len, plain_len) else {
        return RS_CRYPTO_ERR_ARG;
    };

    #[cfg(target_arch = "xtensa")]
    {
        let _ = l;
        return ccm_encrypt_with_idf(
            key, nonce, nonce_len, aad, aad_len, plain, plain_len, cipher_out, tag_out, tag_len,
        );
    }

    #[cfg(not(target_arch = "xtensa"))]
    {
    let mut key_arr = [0u8; 16];
    ptr::copy_nonoverlapping(key, key_arr.as_mut_ptr(), 16);
    let mut rk = [0u32; 44];
    aes128_expand_key(&key_arr, &mut rk);
    volatile_zeroize_u8(&mut key_arr);

    let nonce_slice = core::slice::from_raw_parts(nonce, nonce_len);
    let aad_slice = if aad_len > 0 {
        core::slice::from_raw_parts(aad, aad_len)
    } else {
        &[]
    };

    let mut ctr_blk = Aligned16([0u8; 16]);
    let mut s0 = [0u8; 16];
    let mut mac = Aligned16(ccm_init_mac_and_s0(
        &rk,
        nonce_slice,
        aad_slice,
        plain_len,
        tag_len,
        l,
        &mut ctr_blk.0,
        &mut s0,
    ));

    let mut ks = Aligned16([0u8; 16]);
    let mut offset = 0usize;
    let (mut p0, mut p1, mut p2, mut p3) = (0u32, 0u32, 0u32, 0u32);
    // Load each complete block before writing so exact in-place encryption is
    // safe, while avoiding a separate copy through an aligned staging buffer.
    while offset + 16 <= plain_len {
        p0 = ptr::read_unaligned(plain.add(offset).cast::<u32>());
        p1 = ptr::read_unaligned(plain.add(offset + 4).cast::<u32>());
        p2 = ptr::read_unaligned(plain.add(offset + 8).cast::<u32>());
        p3 = ptr::read_unaligned(plain.add(offset + 12).cast::<u32>());
        ccm_inc_counter(&mut ctr_blk.0, l);
        ks = Aligned16(aes128_encrypt_block(&rk, &ctr_blk.0));
        let kw = &*(ks.0.as_ptr() as *const [u32; 4]);
        let mw = &mut *(mac.0.as_mut_ptr() as *mut [u32; 4]);
        mw[0] ^= p0;
        mw[1] ^= p1;
        mw[2] ^= p2;
        mw[3] ^= p3;
        ptr::write_unaligned(cipher_out.add(offset).cast::<u32>(), p0 ^ kw[0]);
        ptr::write_unaligned(cipher_out.add(offset + 4).cast::<u32>(), p1 ^ kw[1]);
        ptr::write_unaligned(cipher_out.add(offset + 8).cast::<u32>(), p2 ^ kw[2]);
        ptr::write_unaligned(cipher_out.add(offset + 12).cast::<u32>(), p3 ^ kw[3]);
        mac = Aligned16(aes128_encrypt_block(&rk, &mac.0));
        offset += 16;
    }
    // The final partial block is byte-wise and runs at most once.
    let mut p = 0u8;
    if offset < plain_len {
        let chunk_len = plain_len - offset;
        ccm_inc_counter(&mut ctr_blk.0, l);
        ks = Aligned16(aes128_encrypt_block(&rk, &ctr_blk.0));
        for j in 0..chunk_len {
            p = *plain.add(offset + j);
            mac.0[j] ^= p;
            *cipher_out.add(offset + j) = p ^ ks.0[j];
        }
        mac = Aligned16(aes128_encrypt_block(&rk, &mac.0));
    }

    ptr::write_volatile(&mut p0, 0);
    ptr::write_volatile(&mut p1, 0);
    ptr::write_volatile(&mut p2, 0);
    ptr::write_volatile(&mut p3, 0);
    ptr::write_volatile(&mut p, 0);
    for j in 0..tag_len {
        *tag_out.add(j) = mac.0[j] ^ s0[j];
    }

    volatile_zeroize_u32(&mut rk);
    volatile_zeroize_u8(&mut mac.0);
    volatile_zeroize_u8(&mut s0);
    volatile_zeroize_u8(&mut ctr_blk.0);
    volatile_zeroize_u8(&mut ks.0);
    RS_CRYPTO_OK
    }
}

#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rs_crypto_aes_ccm_decrypt(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    cipher: *const u8,
    cipher_len: usize,
    tag: *const u8,
    tag_len: usize,
    plain_out: *mut u8,
) -> i32 {
    if key.is_null()
        || nonce.is_null()
        || tag.is_null()
        || (aad_len > 0 && aad.is_null())
        || (cipher_len > 0 && (cipher.is_null() || plain_out.is_null()))
    {
        return RS_CRYPTO_ERR_ARG;
    }
    let Some(l) = ccm_validate_params(nonce_len, tag_len, cipher_len) else {
        return RS_CRYPTO_ERR_ARG;
    };

    #[cfg(target_arch = "xtensa")]
    {
        let _ = l;
        let rc = ccm_decrypt_with_idf(
            key, nonce, nonce_len, aad, aad_len, cipher, cipher_len, tag, tag_len, plain_out,
        );
        if rc != RS_CRYPTO_OK {
            for i in 0..cipher_len {
                ptr::write_volatile(plain_out.add(i), 0);
            }
        }
        return rc;
    }

    #[cfg(not(target_arch = "xtensa"))]
    {
    let mut key_arr = [0u8; 16];
    ptr::copy_nonoverlapping(key, key_arr.as_mut_ptr(), 16);
    let mut rk = [0u32; 44];
    aes128_expand_key(&key_arr, &mut rk);
    volatile_zeroize_u8(&mut key_arr);

    let nonce_slice = core::slice::from_raw_parts(nonce, nonce_len);
    let aad_slice = if aad_len > 0 {
        core::slice::from_raw_parts(aad, aad_len)
    } else {
        &[]
    };

    let mut ctr_blk = Aligned16([0u8; 16]);
    let mut s0 = [0u8; 16];
    let mut mac = Aligned16(ccm_init_mac_and_s0(
        &rk,
        nonce_slice,
        aad_slice,
        cipher_len,
        tag_len,
        l,
        &mut ctr_blk.0,
        &mut s0,
    ));

    let mut ks = Aligned16([0u8; 16]);
    let mut offset = 0usize;
    let (mut p0, mut p1, mut p2, mut p3) = (0u32, 0u32, 0u32, 0u32);
    // Read all ciphertext words before writing so exact in-place decryption
    // is safe and the block needs no temporary staging copy.
    while offset + 16 <= cipher_len {
        let c0 = ptr::read_unaligned(cipher.add(offset).cast::<u32>());
        let c1 = ptr::read_unaligned(cipher.add(offset + 4).cast::<u32>());
        let c2 = ptr::read_unaligned(cipher.add(offset + 8).cast::<u32>());
        let c3 = ptr::read_unaligned(cipher.add(offset + 12).cast::<u32>());
        ccm_inc_counter(&mut ctr_blk.0, l);
        ks = Aligned16(aes128_encrypt_block(&rk, &ctr_blk.0));
        let kw = &*(ks.0.as_ptr() as *const [u32; 4]);
        let mw = &mut *(mac.0.as_mut_ptr() as *mut [u32; 4]);
        p0 = c0 ^ kw[0];
        p1 = c1 ^ kw[1];
        p2 = c2 ^ kw[2];
        p3 = c3 ^ kw[3];
        mw[0] ^= p0;
        mw[1] ^= p1;
        mw[2] ^= p2;
        mw[3] ^= p3;
        ptr::write_unaligned(plain_out.add(offset).cast::<u32>(), p0);
        ptr::write_unaligned(plain_out.add(offset + 4).cast::<u32>(), p1);
        ptr::write_unaligned(plain_out.add(offset + 8).cast::<u32>(), p2);
        ptr::write_unaligned(plain_out.add(offset + 12).cast::<u32>(), p3);
        mac = Aligned16(aes128_encrypt_block(&rk, &mac.0));
        offset += 16;
    }
    // Final partial block (byte-wise, runs at most once).
    let mut p = 0u8;
    if offset < cipher_len {
        let chunk_len = cipher_len - offset;
        ccm_inc_counter(&mut ctr_blk.0, l);
        ks = Aligned16(aes128_encrypt_block(&rk, &ctr_blk.0));
        for j in 0..chunk_len {
            p = *cipher.add(offset + j) ^ ks.0[j];
            mac.0[j] ^= p;
            *plain_out.add(offset + j) = p;
        }
        mac = Aligned16(aes128_encrypt_block(&rk, &mac.0));
    }

    ptr::write_volatile(&mut p0, 0);
    ptr::write_volatile(&mut p1, 0);
    ptr::write_volatile(&mut p2, 0);
    ptr::write_volatile(&mut p3, 0);
    ptr::write_volatile(&mut p, 0);
    let mut calc_tag = [0u8; 16];
    for j in 0..tag_len {
        calc_tag[j] = mac.0[j] ^ s0[j];
    }

    let mut diff: u8 = 0;
    for j in 0..tag_len {
        diff |= ptr::read_volatile(&calc_tag[j]) ^ ptr::read_volatile(tag.add(j));
    }

    let rc = if diff == 0 {
        RS_CRYPTO_OK
    } else {
        for i in 0..cipher_len {
            ptr::write_volatile(plain_out.add(i), 0);
        }
        RS_CRYPTO_ERR_AUTH
    };

    volatile_zeroize_u32(&mut rk);
    volatile_zeroize_u8(&mut mac.0);
    volatile_zeroize_u8(&mut s0);
    volatile_zeroize_u8(&mut ctr_blk.0);
    volatile_zeroize_u8(&mut ks.0);
    volatile_zeroize_u8(&mut calc_tag);
    rc
    }
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_p256_scalar_mul(
    scalar: *const u8,
    point_xy: *const u8,
    out_xy: *mut u8,
) -> i32 {
    if scalar.is_null() || out_xy.is_null() {
        return RS_CRYPTO_ERR_ARG;
    }

    const PERS: &[u8] = b"openmac-ecp";
    let mut grp = MaybeUninit::<mbedtls_ecp_group>::uninit();
    let mut k = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut p_pt = MaybeUninit::<mbedtls_ecp_point>::uninit();
    let mut r_pt = MaybeUninit::<mbedtls_ecp_point>::uninit();
    let mut entropy = MaybeUninit::<mbedtls_entropy_context>::uninit();
    let mut ctr_drbg = MaybeUninit::<mbedtls_ctr_drbg_context>::uninit();

    mbedtls_ecp_group_init(grp.as_mut_ptr());
    mbedtls_mpi_init(k.as_mut_ptr());
    mbedtls_ecp_point_init(p_pt.as_mut_ptr());
    mbedtls_ecp_point_init(r_pt.as_mut_ptr());
    mbedtls_entropy_init(entropy.as_mut_ptr());
    mbedtls_ctr_drbg_init(ctr_drbg.as_mut_ptr());

    let mut rc = RS_CRYPTO_ERR_INTERNAL;
    'work: {
        if mbedtls_ecp_group_load(grp.as_mut_ptr(), mbedtls_ecp_group_id_MBEDTLS_ECP_DP_SECP256R1) != 0 {
            break 'work;
        }
        let grp_ref = grp.assume_init_ref();
        if mbedtls_mpi_read_binary(k.as_mut_ptr(), scalar, 32) != 0
            || mbedtls_mpi_cmp_int(k.as_ptr(), 1) < 0
            || mbedtls_mpi_cmp_mpi(k.as_ptr(), &grp_ref.N) >= 0
        {
            rc = RS_CRYPTO_ERR_ARG;
            break 'work;
        }

        let base: *const mbedtls_ecp_point = if !point_xy.is_null() {
            if load_p256_point(grp.as_ptr(), p_pt.as_mut_ptr(), point_xy) != 0 {
                rc = RS_CRYPTO_ERR_ARG;
                break 'work;
            }
            p_pt.as_ptr()
        } else {
            &grp_ref.G as *const mbedtls_ecp_point
        };

        if mbedtls_ctr_drbg_seed(
            ctr_drbg.as_mut_ptr(),
            Some(mbedtls_entropy_func),
            entropy.as_mut_ptr() as *mut c_void,
            PERS.as_ptr(),
            PERS.len(),
        ) != 0
        {
            break 'work;
        }
        if mbedtls_ecp_mul(
            grp.as_mut_ptr(),
            r_pt.as_mut_ptr(),
            k.as_ptr(),
            base,
            Some(mbedtls_ctr_drbg_random),
            ctr_drbg.as_mut_ptr() as *mut c_void,
        ) != 0
        {
            break 'work;
        }
        if store_p256_point(grp.as_ptr(), r_pt.as_ptr(), out_xy) != 0 {
            break 'work;
        }
        rc = RS_CRYPTO_OK;
    }

    mbedtls_ctr_drbg_free(ctr_drbg.as_mut_ptr());
    mbedtls_entropy_free(entropy.as_mut_ptr());
    mbedtls_ecp_point_free(r_pt.as_mut_ptr());
    mbedtls_ecp_point_free(p_pt.as_mut_ptr());
    mbedtls_mpi_free(k.as_mut_ptr());
    mbedtls_ecp_group_free(grp.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_p256_point_add(
    p_xy: *const u8,
    q_xy: *const u8,
    out_xy: *mut u8,
) -> i32 {
    if p_xy.is_null() || q_xy.is_null() || out_xy.is_null() {
        return RS_CRYPTO_ERR_ARG;
    }

    let mut grp = MaybeUninit::<mbedtls_ecp_group>::uninit();
    let mut one = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut p_pt = MaybeUninit::<mbedtls_ecp_point>::uninit();
    let mut q_pt = MaybeUninit::<mbedtls_ecp_point>::uninit();
    let mut r_pt = MaybeUninit::<mbedtls_ecp_point>::uninit();

    mbedtls_ecp_group_init(grp.as_mut_ptr());
    mbedtls_mpi_init(one.as_mut_ptr());
    mbedtls_ecp_point_init(p_pt.as_mut_ptr());
    mbedtls_ecp_point_init(q_pt.as_mut_ptr());
    mbedtls_ecp_point_init(r_pt.as_mut_ptr());

    let mut rc = RS_CRYPTO_ERR_INTERNAL;
    'work: {
        if mbedtls_ecp_group_load(grp.as_mut_ptr(), mbedtls_ecp_group_id_MBEDTLS_ECP_DP_SECP256R1) != 0 {
            break 'work;
        }
        if load_p256_point(grp.as_ptr(), p_pt.as_mut_ptr(), p_xy) != 0
            || load_p256_point(grp.as_ptr(), q_pt.as_mut_ptr(), q_xy) != 0
        {
            rc = RS_CRYPTO_ERR_ARG;
            break 'work;
        }
        if mbedtls_mpi_lset(one.as_mut_ptr(), 1) != 0
            || mbedtls_ecp_muladd(
                grp.as_mut_ptr(),
                r_pt.as_mut_ptr(),
                one.as_ptr(),
                p_pt.as_ptr(),
                one.as_ptr(),
                q_pt.as_ptr(),
            ) != 0
        {
            break 'work;
        }
        if store_p256_point(grp.as_ptr(), r_pt.as_ptr(), out_xy) != 0 {
            break 'work;
        }
        rc = RS_CRYPTO_OK;
    }

    mbedtls_ecp_point_free(r_pt.as_mut_ptr());
    mbedtls_ecp_point_free(q_pt.as_mut_ptr());
    mbedtls_ecp_point_free(p_pt.as_mut_ptr());
    mbedtls_mpi_free(one.as_mut_ptr());
    mbedtls_ecp_group_free(grp.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_p256_point_is_on_curve(point_xy: *const u8) -> bool {
    if point_xy.is_null() {
        return false;
    }
    let mut grp = MaybeUninit::<mbedtls_ecp_group>::uninit();
    let mut pt = MaybeUninit::<mbedtls_ecp_point>::uninit();
    mbedtls_ecp_group_init(grp.as_mut_ptr());
    mbedtls_ecp_point_init(pt.as_mut_ptr());

    let ok = mbedtls_ecp_group_load(grp.as_mut_ptr(), mbedtls_ecp_group_id_MBEDTLS_ECP_DP_SECP256R1) == 0
        && load_p256_point(grp.as_ptr(), pt.as_mut_ptr(), point_xy) == 0;

    mbedtls_ecp_point_free(pt.as_mut_ptr());
    mbedtls_ecp_group_free(grp.as_mut_ptr());
    ok
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_p256_solve_y_sq(
    x: *const u8,
    y_sq_out: *mut u8,
    is_qr_out: *mut bool,
    y_sqrt_out: *mut u8,
) -> i32 {
    if x.is_null() || y_sq_out.is_null() || is_qr_out.is_null() {
        return RS_CRYPTO_ERR_ARG;
    }

    let mut grp = MaybeUninit::<mbedtls_ecp_group>::uninit();
    let mut x_mpi = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut y2 = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut tmp = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut exp = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut res = MaybeUninit::<mbedtls_mpi>::uninit();

    mbedtls_ecp_group_init(grp.as_mut_ptr());
    mbedtls_mpi_init(x_mpi.as_mut_ptr());
    mbedtls_mpi_init(y2.as_mut_ptr());
    mbedtls_mpi_init(tmp.as_mut_ptr());
    mbedtls_mpi_init(exp.as_mut_ptr());
    mbedtls_mpi_init(res.as_mut_ptr());

    let mut rc = RS_CRYPTO_ERR_INTERNAL;
    *is_qr_out = false;
    if !y_sqrt_out.is_null() {
        ptr::write_bytes(y_sqrt_out, 0, 32);
    }

    'work: {
        if mbedtls_ecp_group_load(grp.as_mut_ptr(), mbedtls_ecp_group_id_MBEDTLS_ECP_DP_SECP256R1) != 0 {
            break 'work;
        }
        let grp_ref = grp.assume_init_ref();
        if mbedtls_mpi_read_binary(x_mpi.as_mut_ptr(), x, 32) != 0
            || mbedtls_mpi_cmp_mpi(x_mpi.as_ptr(), &grp_ref.P) >= 0
        {
            rc = RS_CRYPTO_ERR_ARG;
            break 'work;
        }

        if mbedtls_mpi_mul_mpi(tmp.as_mut_ptr(), x_mpi.as_ptr(), x_mpi.as_ptr()) != 0
            || mbedtls_mpi_mod_mpi(tmp.as_mut_ptr(), tmp.as_ptr(), &grp_ref.P) != 0
            || mbedtls_mpi_mul_mpi(y2.as_mut_ptr(), tmp.as_ptr(), x_mpi.as_ptr()) != 0
            || mbedtls_mpi_mod_mpi(y2.as_mut_ptr(), y2.as_ptr(), &grp_ref.P) != 0
        {
            break 'work;
        }

        if mbedtls_mpi_mul_int(tmp.as_mut_ptr(), x_mpi.as_ptr(), 3) != 0
            || mbedtls_mpi_mod_mpi(tmp.as_mut_ptr(), tmp.as_ptr(), &grp_ref.P) != 0
            || mbedtls_mpi_sub_mpi(y2.as_mut_ptr(), y2.as_ptr(), tmp.as_ptr()) != 0
        {
            break 'work;
        }
        if mbedtls_mpi_cmp_int(y2.as_ptr(), 0) < 0
            && mbedtls_mpi_add_mpi(y2.as_mut_ptr(), y2.as_ptr(), &grp_ref.P) != 0
        {
            break 'work;
        }

        if mbedtls_mpi_add_mpi(y2.as_mut_ptr(), y2.as_ptr(), &grp_ref.B) != 0
            || mbedtls_mpi_mod_mpi(y2.as_mut_ptr(), y2.as_ptr(), &grp_ref.P) != 0
            || mbedtls_mpi_write_binary(y2.as_ptr(), y_sq_out, 32) != 0
        {
            break 'work;
        }

        if mbedtls_mpi_cmp_int(y2.as_ptr(), 0) == 0 {
            *is_qr_out = true;
            rc = RS_CRYPTO_OK;
            break 'work;
        }

        if mbedtls_mpi_sub_int(exp.as_mut_ptr(), &grp_ref.P, 1) != 0
            || mbedtls_mpi_shift_r(exp.as_mut_ptr(), 1) != 0
            || mbedtls_mpi_exp_mod(res.as_mut_ptr(), y2.as_ptr(), exp.as_ptr(), &grp_ref.P, ptr::null_mut()) != 0
        {
            break 'work;
        }

        if mbedtls_mpi_cmp_int(res.as_ptr(), 1) == 0 {
            *is_qr_out = true;
            if !y_sqrt_out.is_null() {
                if mbedtls_mpi_add_int(exp.as_mut_ptr(), &grp_ref.P, 1) != 0
                    || mbedtls_mpi_shift_r(exp.as_mut_ptr(), 2) != 0
                    || mbedtls_mpi_exp_mod(res.as_mut_ptr(), y2.as_ptr(), exp.as_ptr(), &grp_ref.P, ptr::null_mut()) != 0
                    || mbedtls_mpi_write_binary(res.as_ptr(), y_sqrt_out, 32) != 0
                {
                    break 'work;
                }
            }
        }
        rc = RS_CRYPTO_OK;
    }

    mbedtls_mpi_free(res.as_mut_ptr());
    mbedtls_mpi_free(exp.as_mut_ptr());
    mbedtls_mpi_free(tmp.as_mut_ptr());
    mbedtls_mpi_free(y2.as_mut_ptr());
    mbedtls_mpi_free(x_mpi.as_mut_ptr());
    mbedtls_ecp_group_free(grp.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_mod_add(
    a: *const u8,
    b: *const u8,
    modulus: *const u8,
    out: *mut u8,
) -> i32 {
    if a.is_null() || b.is_null() || modulus.is_null() || out.is_null() {
        return RS_CRYPTO_ERR_ARG;
    }
    let mut a_m = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut b_m = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut m_m = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut r_m = MaybeUninit::<mbedtls_mpi>::uninit();
    mbedtls_mpi_init(a_m.as_mut_ptr());
    mbedtls_mpi_init(b_m.as_mut_ptr());
    mbedtls_mpi_init(m_m.as_mut_ptr());
    mbedtls_mpi_init(r_m.as_mut_ptr());

    let mut rc = RS_CRYPTO_ERR_INTERNAL;
    'work: {
        if mbedtls_mpi_read_binary(a_m.as_mut_ptr(), a, 32) != 0
            || mbedtls_mpi_read_binary(b_m.as_mut_ptr(), b, 32) != 0
            || mbedtls_mpi_read_binary(m_m.as_mut_ptr(), modulus, 32) != 0
            || mbedtls_mpi_cmp_int(m_m.as_ptr(), 0) <= 0
        {
            rc = RS_CRYPTO_ERR_ARG;
            break 'work;
        }
        if mbedtls_mpi_add_mpi(r_m.as_mut_ptr(), a_m.as_ptr(), b_m.as_ptr()) != 0
            || mbedtls_mpi_mod_mpi(r_m.as_mut_ptr(), r_m.as_ptr(), m_m.as_ptr()) != 0
            || mbedtls_mpi_write_binary(r_m.as_ptr(), out, 32) != 0
        {
            break 'work;
        }
        rc = RS_CRYPTO_OK;
    }

    mbedtls_mpi_free(r_m.as_mut_ptr());
    mbedtls_mpi_free(m_m.as_mut_ptr());
    mbedtls_mpi_free(b_m.as_mut_ptr());
    mbedtls_mpi_free(a_m.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_mod_mul(
    a: *const u8,
    b: *const u8,
    modulus: *const u8,
    out: *mut u8,
) -> i32 {
    if a.is_null() || b.is_null() || modulus.is_null() || out.is_null() {
        return RS_CRYPTO_ERR_ARG;
    }
    let mut a_m = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut b_m = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut m_m = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut r_m = MaybeUninit::<mbedtls_mpi>::uninit();
    mbedtls_mpi_init(a_m.as_mut_ptr());
    mbedtls_mpi_init(b_m.as_mut_ptr());
    mbedtls_mpi_init(m_m.as_mut_ptr());
    mbedtls_mpi_init(r_m.as_mut_ptr());

    let mut rc = RS_CRYPTO_ERR_INTERNAL;
    'work: {
        if mbedtls_mpi_read_binary(a_m.as_mut_ptr(), a, 32) != 0
            || mbedtls_mpi_read_binary(b_m.as_mut_ptr(), b, 32) != 0
            || mbedtls_mpi_read_binary(m_m.as_mut_ptr(), modulus, 32) != 0
            || mbedtls_mpi_cmp_int(m_m.as_ptr(), 0) <= 0
        {
            rc = RS_CRYPTO_ERR_ARG;
            break 'work;
        }
        if mbedtls_mpi_mul_mpi(r_m.as_mut_ptr(), a_m.as_ptr(), b_m.as_ptr()) != 0
            || mbedtls_mpi_mod_mpi(r_m.as_mut_ptr(), r_m.as_ptr(), m_m.as_ptr()) != 0
            || mbedtls_mpi_write_binary(r_m.as_ptr(), out, 32) != 0
        {
            break 'work;
        }
        rc = RS_CRYPTO_OK;
    }

    mbedtls_mpi_free(r_m.as_mut_ptr());
    mbedtls_mpi_free(m_m.as_mut_ptr());
    mbedtls_mpi_free(b_m.as_mut_ptr());
    mbedtls_mpi_free(a_m.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_zeroize(buf: *mut c_void, len: usize) {
    if !buf.is_null() && len > 0 {
        mbedtls_platform_zeroize(buf, len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes128_fips197_known_answer() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        let expected: [u8; 16] = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
            0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a,
        ];
        let mut rk = [0u32; 44];
        aes128_expand_key(&key, &mut rk);
        assert_eq!(aes128_encrypt_block(&rk, &pt), expected);
    }

    #[test]
    fn rfc3610_packet_vector_1_and_ccmp_vector_7() {
        // RFC 3610 Section 8, Packet Vector #1 (M=8, L=2, nonce=13B, AAD=8B, payload=23B).
        let key: [u8; 16] = [
            0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
            0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
        ];
        let nonce: [u8; 13] = [
            0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
        ];
        let aad: [u8; 8] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        let plain: [u8; 23] = [
            0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        ];
        let expected_ct_and_tag: [u8; 31] = [
            0x58, 0x8C, 0x97, 0x9A, 0x61, 0xC6, 0x63, 0xD2,
            0xF0, 0x66, 0xD0, 0xC2, 0xC0, 0xF9, 0x89, 0x80,
            0x6D, 0x5F, 0x6B, 0x61, 0xDA, 0xC3, 0x84, 0x17,
            0xE8, 0xD1, 0x2C, 0xFD, 0xF9, 0x26, 0xE0,
        ];

        let mut ct = [0u8; 23];
        let mut tag = [0u8; 8];
        let rc = unsafe {
            rs_crypto_aes_ccm_encrypt(
                key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                plain.as_ptr(),
                plain.len(),
                ct.as_mut_ptr(),
                tag.as_mut_ptr(),
                tag.len(),
            )
        };
        assert_eq!(rc, RS_CRYPTO_OK);
        assert_eq!(&ct[..], &expected_ct_and_tag[..23]);
        assert_eq!(&tag[..], &expected_ct_and_tag[23..]);

        let mut dec = [0u8; 23];
        let rc = unsafe {
            rs_crypto_aes_ccm_decrypt(
                key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                ct.as_ptr(),
                ct.len(),
                tag.as_ptr(),
                tag.len(),
                dec.as_mut_ptr(),
            )
        };
        assert_eq!(rc, RS_CRYPTO_OK);
        assert_eq!(dec, plain);

        // In-place encrypt & decrypt check.
        let mut inplace = plain;
        assert_eq!(
            unsafe {
                rs_crypto_aes_ccm_encrypt(
                    key.as_ptr(),
                    nonce.as_ptr(),
                    nonce.len(),
                    aad.as_ptr(),
                    aad.len(),
                    inplace.as_ptr(),
                    inplace.len(),
                    inplace.as_mut_ptr(),
                    tag.as_mut_ptr(),
                    tag.len(),
                )
            },
            RS_CRYPTO_OK
        );
        assert_eq!(&inplace[..], &expected_ct_and_tag[..23]);
        assert_eq!(
            unsafe {
                rs_crypto_aes_ccm_decrypt(
                    key.as_ptr(),
                    nonce.as_ptr(),
                    nonce.len(),
                    aad.as_ptr(),
                    aad.len(),
                    inplace.as_ptr(),
                    inplace.len(),
                    tag.as_ptr(),
                    tag.len(),
                    inplace.as_mut_ptr(),
                )
            },
            RS_CRYPTO_OK
        );
        assert_eq!(inplace, plain);
    }

    #[test]
    fn ccm_auth_failure_zeroises_plain_out_and_returns_err_auth() {
        let key = [0x42u8; 16];
        let nonce = [0x11u8; 13];
        let aad = [0xAAu8; 30]; // 4-addr IEEE 802.11s AAD length
        let plain = [0x5Au8; 67];
        let mut ct = [0u8; 67];
        let mut tag = [0u8; 8];

        assert_eq!(
            unsafe {
                rs_crypto_aes_ccm_encrypt(
                    key.as_ptr(),
                    nonce.as_ptr(),
                    nonce.len(),
                    aad.as_ptr(),
                    aad.len(),
                    plain.as_ptr(),
                    plain.len(),
                    ct.as_mut_ptr(),
                    tag.as_mut_ptr(),
                    tag.len(),
                )
            },
            RS_CRYPTO_OK
        );

        // 1. Corrupted tag -> RS_CRYPTO_ERR_AUTH (-3) and zeroed plain_out.
        let mut bad_tag = tag;
        bad_tag[7] ^= 0x01;
        let mut out = [0xFFu8; 67];
        assert_eq!(
            unsafe {
                rs_crypto_aes_ccm_decrypt(
                    key.as_ptr(),
                    nonce.as_ptr(),
                    nonce.len(),
                    aad.as_ptr(),
                    aad.len(),
                    ct.as_ptr(),
                    ct.len(),
                    bad_tag.as_ptr(),
                    bad_tag.len(),
                    out.as_mut_ptr(),
                )
            },
            RS_CRYPTO_ERR_AUTH
        );
        assert_eq!(out, [0u8; 67]);

        // 2. Corrupted ciphertext -> RS_CRYPTO_ERR_AUTH (-3) and zeroed plain_out.
        let mut bad_ct = ct;
        bad_ct[33] ^= 0x80;
        let mut out2 = [0xEEu8; 67];
        assert_eq!(
            unsafe {
                rs_crypto_aes_ccm_decrypt(
                    key.as_ptr(),
                    nonce.as_ptr(),
                    nonce.len(),
                    aad.as_ptr(),
                    aad.len(),
                    bad_ct.as_ptr(),
                    bad_ct.len(),
                    tag.as_ptr(),
                    tag.len(),
                    out2.as_mut_ptr(),
                )
            },
            RS_CRYPTO_ERR_AUTH
        );
        assert_eq!(out2, [0u8; 67]);

        // 3. Corrupted AAD -> RS_CRYPTO_ERR_AUTH (-3) and zeroed plain_out.
        let mut bad_aad = aad;
        bad_aad[0] ^= 0x02;
        let mut out3 = [0xDDu8; 67];
        assert_eq!(
            unsafe {
                rs_crypto_aes_ccm_decrypt(
                    key.as_ptr(),
                    nonce.as_ptr(),
                    nonce.len(),
                    bad_aad.as_ptr(),
                    bad_aad.len(),
                    ct.as_ptr(),
                    ct.len(),
                    tag.as_ptr(),
                    tag.len(),
                    out3.as_mut_ptr(),
                )
            },
            RS_CRYPTO_ERR_AUTH
        );
        assert_eq!(out3, [0u8; 67]);
    }

    #[test]
    fn ccm_cross_check_against_mbedtls_across_sizes() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
            0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
        ];

        for &(nonce_len, aad_len, payload_len, tag_len) in &[
            (13usize, 0usize, 0usize, 8usize),
            (13, 22, 0, 8),
            (13, 22, 1, 8),
            (13, 22, 15, 8),
            (13, 22, 16, 8),
            (13, 28, 17, 8),
            (13, 30, 1472, 8),
            (12, 16, 63, 16),
            (7, 35, 129, 4),
        ] {
            let mut nonce = [0u8; 13];
            for (i, b) in nonce.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(17).wrapping_add(3);
            }
            let mut aad = std::vec![0u8; aad_len];
            for (i, b) in aad.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(31).wrapping_add(7);
            }
            let mut plain = std::vec![0u8; payload_len];
            for (i, b) in plain.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(13).wrapping_add(0x55);
            }

            let mut rs_ct = std::vec![0u8; payload_len];
            let mut rs_tag = std::vec![0u8; tag_len];
            let aad_ptr = if aad_len == 0 { ptr::null() } else { aad.as_ptr() };
            let plain_ptr = if payload_len == 0 { ptr::null() } else { plain.as_ptr() };
            let rs_ct_ptr = if payload_len == 0 { ptr::null_mut() } else { rs_ct.as_mut_ptr() };

            assert_eq!(
                unsafe {
                    rs_crypto_aes_ccm_encrypt(
                        key.as_ptr(),
                        nonce.as_ptr(),
                        nonce_len,
                        aad_ptr,
                        aad_len,
                        plain_ptr,
                        payload_len,
                        rs_ct_ptr,
                        rs_tag.as_mut_ptr(),
                        tag_len,
                    )
                },
                RS_CRYPTO_OK
            );

            // Cross-check against mbedTLS reference C implementation.
            let mut mb_ct = std::vec![0u8; payload_len];
            let mut mb_tag = std::vec![0u8; tag_len];
            let mb_ct_ptr = if payload_len == 0 { ptr::null_mut() } else { mb_ct.as_mut_ptr() };
            unsafe {
                let mut ccm = MaybeUninit::<mbedtls_ccm_context>::uninit();
                mbedtls_ccm_init(ccm.as_mut_ptr());
                assert_eq!(
                    mbedtls_ccm_setkey(
                        ccm.as_mut_ptr(),
                        mbedtls_cipher_id_t_MBEDTLS_CIPHER_ID_AES,
                        key.as_ptr(),
                        128,
                    ),
                    0
                );
                assert_eq!(
                    mbedtls_ccm_encrypt_and_tag(
                        ccm.as_mut_ptr(),
                        payload_len,
                        nonce.as_ptr(),
                        nonce_len,
                        aad_ptr,
                        aad_len,
                        plain_ptr,
                        mb_ct_ptr,
                        mb_tag.as_mut_ptr(),
                        tag_len,
                    ),
                    0
                );
                mbedtls_ccm_free(ccm.as_mut_ptr());
            }

            assert_eq!(rs_ct, mb_ct, "ciphertext mismatch for len={payload_len}");
            assert_eq!(rs_tag, mb_tag, "tag mismatch for len={payload_len}");

            let mut rs_dec = std::vec![0u8; payload_len];
            let rs_dec_ptr = if payload_len == 0 { ptr::null_mut() } else { rs_dec.as_mut_ptr() };
            assert_eq!(
                unsafe {
                    rs_crypto_aes_ccm_decrypt(
                        key.as_ptr(),
                        nonce.as_ptr(),
                        nonce_len,
                        aad_ptr,
                        aad_len,
                        if payload_len == 0 { ptr::null() } else { rs_ct.as_ptr() },
                        payload_len,
                        rs_tag.as_ptr(),
                        tag_len,
                        rs_dec_ptr,
                    )
                },
                RS_CRYPTO_OK
            );
            assert_eq!(rs_dec, plain);

            let mut in_place = std::vec![0u8; payload_len + 1];
            in_place[1..].copy_from_slice(&plain);
            let mut in_place_tag = std::vec![0u8; tag_len];
            let in_place_ptr = if payload_len == 0 {
                ptr::null_mut()
            } else {
                unsafe { in_place.as_mut_ptr().add(1) }
            };
            assert_eq!(
                unsafe {
                    rs_crypto_aes_ccm_encrypt(
                        key.as_ptr(),
                        nonce.as_ptr(),
                        nonce_len,
                        aad_ptr,
                        aad_len,
                        in_place_ptr,
                        payload_len,
                        in_place_ptr,
                        in_place_tag.as_mut_ptr(),
                        tag_len,
                    )
                },
                RS_CRYPTO_OK
            );
            assert_eq!(&in_place[1..], rs_ct);
            assert_eq!(in_place_tag, rs_tag);

            let in_place_ptr = if payload_len == 0 {
                ptr::null_mut()
            } else {
                unsafe { in_place.as_mut_ptr().add(1) }
            };
            assert_eq!(
                unsafe {
                    rs_crypto_aes_ccm_decrypt(
                        key.as_ptr(),
                        nonce.as_ptr(),
                        nonce_len,
                        aad_ptr,
                        aad_len,
                        in_place_ptr,
                        payload_len,
                        in_place_tag.as_ptr(),
                        tag_len,
                        in_place_ptr,
                    )
                },
                RS_CRYPTO_OK
            );
            assert_eq!(&in_place[1..], plain);
        }
    }
}
