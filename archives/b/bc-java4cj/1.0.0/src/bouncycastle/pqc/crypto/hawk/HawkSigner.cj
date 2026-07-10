// HawkSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hawk.HawkSigner
// 模块: bouncycastle::pqc::crypto::hawk

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner
use bouncycastle::util::Arrays
use std::security

class HawkSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            pubKey = null;

            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (HawkPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (HawkPrivateKeyParameters)param;
                random = CryptoServicesRegistrar.getSecureRandom();
            }
            params = privKey.getParameters() {
    }
    else        {
            pubKey = (HawkPublicKeyParameters)param;
            params = pubKey.getParameters();
            privKey = null;
            random = null;
        }
    engine = new HawkEngine()
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    let logn: Int64 = params.logn
    let sigLen: Int64 = hawkSigSize(logn)
    let sig: Array<Int8> = Array<Int8>(sigLen)
    let sc: SHAKEDigest = SHAKEDigest(256)
    sc.update(message, 0, message.size)
    let tmp: Array<Int8> = Array<Int8>(hawkTmpSizeSign(logn))
    let result: Int64 = hawkSignFinish(logn, sig, sc, privKey.getEncoded(), tmp, tmp.size)
    if (result == 0)        {
            throw new IllegalStateException("Signing failed") {
    }
    return sig
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    if (pubKey == null)        {
            throw new IllegalStateException("HawkSigner not initialized for verification") {
    }
    let logn: Int64 = params.logn
    if (signature.size != HawkVerifier.hawkSigSize(logn)) {
        return false
    }
    let sc: SHAKEDigest = SHAKEDigest(256)
    sc.update(message, 0, message.size)
    return HawkVerifier.verifyInner(logn, signature, 0, sc, pubKey.getEncoded())
    }

    static public func hawkSignStart(): SHAKEDigest {
    return SHAKEDigest(256)
    }

    public func hawkSignFinish(logn: Int64, sig: Array<Int8>, scData: SHAKEDigest, priv: Array<Int8>, tmp: Array<Int8>, tmpLen: Int64): Int64 {
    return signFinishInner(logn, 1, sig, scData, priv, hawkPrivKeySize(logn), tmp, tmpLen)
    }

    static public func basisM2Mul(logn: Int64, t0: Array<Int8>, t0Offset: Int64, t1: Array<Int8>, t1Offset: Int64, h0: Array<Int8>, h0Offset: Int64, h1: Array<Int8>, h1Offset: Int64, f2: Array<Int8>, f2Offset: Int64, g2: Array<Int8>, g2Offset: Int64, F2: Array<Int8>, F2Offset: Int64, G2: Array<Int8>, G2Offset: Int64, tmp: Array<Int8>, tmpOffset: Int64) {
    let n: Int64 = 1 << logn
    let byteLen: Int64 = n >> 3
    let w1Offset: Int64 = tmpOffset
    let w2Offset: Int64 = w1Offset + byteLen
    match (logn)        {
        case 8:
            bpMulmod256(t0, t0Offset, h0, h0Offset, f2, f2Offset, tmp, w2Offset);
            bpMulmod256(tmp, w1Offset, h1, h1Offset, F2, F2Offset, tmp, w2Offset);
            bpXor256(t0, t0Offset, t0, t0Offset, tmp, w1Offset);
            bpMulmod256(t1, t1Offset, h0, h0Offset, g2, g2Offset, tmp, w2Offset);
            bpMulmod256(tmp, w1Offset, h1, h1Offset, G2, G2Offset, tmp, w2Offset);
            bpXor256(t1, t1Offset, t1, t1Offset, tmp, w1Offset);
            break;
        case 9:
            bpMulmod512(t0, t0Offset, h0, h0Offset, f2, f2Offset, tmp, w2Offset);
            bpMulmod512(tmp, w1Offset, h1, h1Offset, F2, F2Offset, tmp, w2Offset);
            bpXor512(t0, t0Offset, t0, t0Offset, tmp, w1Offset);
            bpMulmod512(t1, t1Offset, h0, h0Offset, g2, g2Offset, tmp, w2Offset);
            bpMulmod512(tmp, w1Offset, h1, h1Offset, G2, G2Offset, tmp, w2Offset);
            bpXor512(t1, t1Offset, t1, t1Offset, tmp, w1Offset);
            break;
        case 10:
            bpMulmod1024(t0, t0Offset, h0, h0Offset, f2, f2Offset, tmp, w2Offset);
            bpMulmod1024(tmp, w1Offset, h1, h1Offset, F2, F2Offset, tmp, w2Offset);
            bpXor1024(t0, t0Offset, t0, t0Offset, tmp, w1Offset);
            bpMulmod1024(t1, t1Offset, h0, h0Offset, g2, g2Offset, tmp, w2Offset);
            bpMulmod1024(tmp, w1Offset, h1, h1Offset, G2, G2Offset, tmp, w2Offset);
            bpXor1024(t1, t1Offset, t1, t1Offset, tmp, w1Offset);
            break;
        default:
            throw new IllegalArgumentException("Unsupported logn: " + logn) {
    }
    }

    static public func bpMulmod256(d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64, tmp: Array<Int8>, tmpOffset: Int64) {
    bpMulmodGeneric(256, 128, d, dOffset, a, aOffset, b, bOffset, tmp, tmpOffset)
    }

    static public func bpMulmod512(d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64, tmp: Array<Int8>, tmpOffset: Int64) {
    bpMulmodGeneric(512, 256, d, dOffset, a, aOffset, b, bOffset, tmp, tmpOffset)
    }

    static public func bpMulmod1024(d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64, tmp: Array<Int8>, tmpOffset: Int64) {
    bpMulmodGeneric(1024, 512, d, dOffset, a, aOffset, b, bOffset, tmp, tmpOffset)
    }

    static public func bpMulmodGeneric(n: Int64, hn: Int64, d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64, tmp: Array<Int8>, tmpOffset: Int64) {
    let byteLen: Int64 = n / 8
    let halfByteLen: Int64 = hn / 8
    let t1Offset: Int64 = tmpOffset
    let t2Offset: Int64 = t1Offset + byteLen
    // t1 <- (a0 + a1)*(b0 + b1)
    (b0 + b1)        bpXor(hn, d, dOffset, a, aOffset, a, aOffset + halfByteLen)
    bpXor(hn, d, dOffset + halfByteLen, b, bOffset, b, bOffset + halfByteLen)
    bpXor(n, tmp, t1Offset, d, dOffset, d, dOffset + halfByteLen)
    tmp.fill(t1Offset, t1Offset + byteLen, (byte)0)
    bpMuladd(hn, tmp, t1Offset, d, dOffset, d, dOffset + halfByteLen, tmp, t2Offset)
    // d <- a0*b0 + a1*b1
    0 + a1*b1        d.fill(dOffset, dOffset + byteLen, (byte)0)
    bpMuladd(hn, d, dOffset, a, aOffset, b, bOffset, tmp, t2Offset)
    bpMuladd(hn, d, dOffset, a, aOffset + halfByteLen, b, bOffset + halfByteLen, tmp, t2Offset)
    // t1 <- t1 + d = a0*b1 + a1*b0
    1 + a1*b0        bpXor(n, tmp, t1Offset, tmp, t1Offset, d, dOffset)
    // d <- d + rotate_{n/2}(t1)
    {n/2}
    (bpXor(hn, d, dOffset, d, dOffset, tmp, t1Offset + halfByteLen) as t1)
    bpXor(hn, d, dOffset + halfByteLen, d, dOffset + halfByteLen, tmp, t1Offset)
    }

    static public func bpMuladd(size: Int64, d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64, tmp: Array<Int8>, tmpOffset: Int64) {
    match (size)        {
        case SIZE_64:
            bpMuladd64(d, dOffset, a, aOffset, b, bOffset, tmp, tmpOffset);
            break;
        case SIZE_128:
            bpMuladd128(d, dOffset, a, aOffset, b, bOffset, tmp, tmpOffset);
            break;
        case SIZE_256:
            bpMuladd256(d, dOffset, a, aOffset, b, bOffset, tmp, tmpOffset);
            break;
        case SIZE_512:
            bpMuladd512(d, dOffset, a, aOffset, b, bOffset, tmp, tmpOffset);
            break;
        default:
            throw new IllegalArgumentException("Unsupported size: " + size) {
    }
    }

    static public func bpMuladd128(d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64, tmp: Array<Int8>, tmpOffset: Int64) {
    // Use optimized implementation for 128-bit polynomials
    ynomials        int t1Offset = tmpOffset
    let t2Offset: Int64 = t1Offset + BYTES_128
    // Karatsuba algorithm for 128-bit polynomials (split into 64-bit halves)
    // t1 = (a0+a1)*(b0+b1) + d0 + d1
    // d0 += a0*b0
    // d1 += a1*b1
    // t1 = t1 + d0 + d1 = a0*b1 + a1*b0
    // d += (x^64)*t1: d[8:24] ⊕= t1[0:16]
    t halves)        bpXor64(tmp, t2Offset, a, aOffset, a, aOffset + BYTES_64); // a0 + a1        bpXor64(tmp, t2Offset + BYTES_64, b, bOffset, b, bOffset + BYTES_64); // b0 + b1+ d0 + d1        bpXor128(tmp, t1Offset, d, dOffset, d, dOffset + BYTES_128);        bpMuladd64(tmp, t1Offset, tmp, t2Offset, tmp, t2Offset + BYTES_64, tmp, t2Offset + BYTES_128); += a0*b0        bpMuladd64(d, dOffset, a, aOffset, b, bOffset, tmp, t2Offset); += a1*b1        bpMuladd64(d, dOffset + BYTES_128, a, aOffset + BYTES_64, b, bOffset + BYTES_64, tmp, t2Offset);1 + a1*b0        bpXor128(tmp, t1Offset, tmp, t1Offset, d, dOffset);        bpXor128(tmp, t1Offset, tmp, t1Offset, d, dOffset + BYTES_128); t1[0:16]        bpXor128(d, dOffset + BYTES_64, d, dOffset + BYTES_64, tmp, t1Offset)
    }

    static public func bpXor64(d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64) {
    // Process 64 bits as a single long
    gle long        long aVal = bytesToLong(a, aOffset)
    let bVal: Int64 = bytesToLong(b, bOffset)
    let result: Int64 = aVal ^ bVal
    longToBytes(result, d, dOffset)
    }

    static public func bpXor128(d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64) {
    // Process as two 64-bit chunks
    t chunks        bpXor64(d, dOffset, a, aOffset, b, bOffset)
    bpXor64(d, dOffset + 8, a, aOffset + 8, b, bOffset + 8)
    }

    static public func getTmpSize(polynomialSize: Int64): Int64 {
    match (polynomialSize)        {
        case SIZE_64:
            return BYTES_64 * 4;  // t1(8) + t2(8) + t3(8) + extra
        case SIZE_128:
            return BYTES_128 * 3; // t1(16) + t2(16) + t3(16)
        case SIZE_256:
            return BYTES_256 * 3; // t1(32) + t2(32) + t3(32)
        case SIZE_512:
            return BYTES_512 * 3; // t1(64) + t2(64) + t3(64)
        default:
            throw new IllegalArgumentException("Unsupported size: " + polynomialSize) {
    }
    }

    static public func bpXor256(d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64) {
    for (u in 0..32) {
        d[dOffset + u] = (byte)(a[aOffset + u] ^ b[bOffset + u])
    }
    }

    static public func bpXor512(d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64) {
    for (u in 0..64) {
        d[dOffset + u] = (byte)(a[aOffset + u] ^ b[bOffset + u])
    }
    }

    static public func bpXor1024(d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64) {
    for (u in 0..128) {
        d[dOffset + u] = (byte)(a[aOffset + u] ^ b[bOffset + u])
    }
    }

    static public func bpXor(bitSize: Int64, d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64) {
    let byteSize: Int64 = bitSize / 8
    for (u in 0..byteSize) {
        d[dOffset + u] = (byte)(a[aOffset + u] ^ b[bOffset + u])
    }
    }

    static public func bpMuladd64(d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64, tmp: Array<Int8>, tmpOffset: Int64) {
    // tmp parameter is unused in this implementation, following the C code
    // Decode 32-bit halves from little-endian bytes
    e C codeian bytes        int a0 = dec32le(a, aOffset)
    // First 32 bits of a
    let a1: Int64 = dec32le(a, aOffset + 4)
    // Second 32 bits of a
    let b0: Int64 = dec32le(b, bOffset)
    // First 32 bits of b
    let b1: Int64 = dec32le(b, bOffset + 4)
    // Second 32 bits of b
    // Compute the three 64-bit polynomial products using Karatsuba approach
    approach        long c0 = bpMul32(a0, b0)
    // a0 * b0
    let c1: Int64 = bpMul32(a1, b1)
    // a1 * b1
    // (a0 + a1) * (b0 + b1) - c0 - c1 = a0*b1 + a1*b0
    + a1*b0        long c2 = bpMul32(a0 ^ a1, b0 ^ b1) ^ c0 ^ c1
    // Combine results and accumulate into destination
    // Lower 64 bits: c0 ^ (c2 << 32)
    // Upper 64 bits: c1 ^ (c2 >>> 32)
    // Encode results back to little-endian bytes
    stination2 << 32)        long lowerResult = dec64le(d, dOffset) ^ c0 ^ (c2 << 32); >>> 32)        long upperResult = dec64le(d, dOffset + 8) ^ c1 ^ (c2 >>> 32);ian bytes        enc64le(d, dOffset, lowerResult);        enc64le(d, dOffset + 8, upperResult)
    }

    static public func dec32le(src: Array<Int8>, srcOffset: Int64): Int64 {
    return (src[srcOffset] & 0xFF) |            ((src[srcOffset + 1] & 0xFF) << 8) |            ((src[srcOffset + 2] & 0xFF) << 16) |            ((src[srcOffset + 3] & 0xFF) << 24)
    }

    static public func bpMul32(x: Int64, y: Int64): Int64 {
    // Extract bits with specific masks to create "holes" for carries
    carries        int x0 = x & 0x11111111
    // Every 4th bit, starting at bit 0
    let x1: Int64 = x & 0x22222222
    // Every 4th bit, starting at bit 1
    let x2: Int64 = x & 0x44444444
    // Every 4th bit, starting at bit 2
    let x3: Int64 = x & 0x88888888
    // Every 4th bit, starting at bit 3
    let y0: Int64 = y & 0x11111111
    let y1: Int64 = y & 0x22222222
    let y2: Int64 = y & 0x44444444
    let y3: Int64 = y & 0x88888888
    // Perform the 4x4 multiplication in GF(2) - equivalent to carry-less multiplication
    plication        long z0 = mul64(x0, y0) ^ mul64(x1, y3) ^ mul64(x2, y2) ^ mul64(x3, y1)
    let z1: Int64 = mul64(x0, y1) ^ mul64(x1, y0) ^ mul64(x2, y3) ^ mul64(x3, y2)
    let z2: Int64 = mul64(x0, y2) ^ mul64(x1, y1) ^ mul64(x2, y0) ^ mul64(x3, y3)
    let z3: Int64 = mul64(x0, y3) ^ mul64(x1, y2) ^ mul64(x2, y1) ^ mul64(x3, y0)
    // Apply masks to isolate the bits in their proper positions
    positions        z0 &= 0x1111111111111111L
    z1 &= 0x2222222222222222L
    z2 &= 0x4444444444444444L
    z3 &= 0x8888888888888888L
    // Combine all the partial results
    l results        return z0 | z1 | z2 | z3
    }

    static public func mul64(a: Int64, b: Int64): Int64 {
    // Convert to long to avoid sign extension issues, then multiply
    multiply        return (a & 0xFFFFFFFFL) * (b & 0xFFFFFFFFL)
    }

    static public func enc64le(dst: Array<Int8>, dstOffset: Int64, x: Int64) {
    dst[dstOffset] = (byte)(x & 0xFF)
    dst[dstOffset + 1] = (byte)((x >>> 8) & 0xFF)
    dst[dstOffset + 2] = (byte)((x >>> 16) & 0xFF)
    dst[dstOffset + 3] = (byte)((x >>> 24) & 0xFF)
    dst[dstOffset + 4] = (byte)((x >>> 32) & 0xFF)
    dst[dstOffset + 5] = (byte)((x >>> 40) & 0xFF)
    dst[dstOffset + 6] = (byte)((x >>> 48) & 0xFF)
    dst[dstOffset + 7] = (byte)((x >>> 56) & 0xFF)
    }

    static public func bpMuladd256(d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64, tmp: Array<Int8>, tmpOffset: Int64) {
    final int n = 256
    final int hn = 128
    final int byteLen = n / 8
    final int halfByteLen = hn / 8
    // Temporary buffers within the provided tmp array
    tmp array        int t1Offset = tmpOffset
    let t2Offset: Int64 = t1Offset + byteLen
    let t3Offset: Int64 = t2Offset + byteLen
    // t1 <- (a0 + a1)*(b0 + b1) + d0 + d1
    + d0 + d1        bpXor128(tmp, t2Offset, a, aOffset, a, aOffset + halfByteLen)
    // a0 + a1
    bpXor128(tmp, t2Offset + halfByteLen, b, bOffset, b, bOffset + halfByteLen)
    // b0 + b1
    bpXor256(tmp, t1Offset, d, dOffset, d, dOffset + byteLen)
    // d0 + d1
    bpMuladd128(tmp, t1Offset, tmp, t2Offset, tmp, t2Offset + halfByteLen, tmp, t3Offset)
    // d0 <- d0 + a0*b0
    0 + a0*b0        bpMuladd128(d, dOffset, a, aOffset, b, bOffset, tmp, t3Offset)
    // d1 <- d1 + a1*b1
    1 + a1*b1        bpMuladd128(d, dOffset + byteLen, a, aOffset + halfByteLen, b, bOffset + halfByteLen, tmp, t3Offset)
    // t1 <- t1 + d0 + d1 = a0*b1 + a1*b0
    1 + a1*b0        bpXor256(tmp, t1Offset, tmp, t1Offset, d, dOffset)
    bpXor256(tmp, t1Offset, tmp, t1Offset, d, dOffset + byteLen)
    // d <- d + (x^{n/2})*t1: d[16:48] ⊕= t1[0:32]
    t1[0:32]        bpXor256(d, dOffset + halfByteLen, d, dOffset + halfByteLen, tmp, t1Offset)
    }

    static public func bpMuladd512(d: Array<Int8>, dOffset: Int64, a: Array<Int8>, aOffset: Int64, b: Array<Int8>, bOffset: Int64, tmp: Array<Int8>, tmpOffset: Int64) {
    final int n = 512
    final int hn = 256
    final int byteLen = n / 8
    final int halfByteLen = hn / 8
    // Temporary buffers within the provided tmp array
    tmp array        int t1Offset = tmpOffset
    let t2Offset: Int64 = t1Offset + byteLen
    let t3Offset: Int64 = t2Offset + byteLen
    // t1 <- (a0 + a1)*(b0 + b1) + d0 + d1
    + d0 + d1        bpXor256(tmp, t2Offset, a, aOffset, a, aOffset + halfByteLen)
    // a0 + a1
    bpXor256(tmp, t2Offset + halfByteLen, b, bOffset, b, bOffset + halfByteLen)
    // b0 + b1
    bpXor512(tmp, t1Offset, d, dOffset, d, dOffset + byteLen)
    // d0 + d1
    bpMuladd256(tmp, t1Offset, tmp, t2Offset, tmp, t2Offset + halfByteLen, tmp, t3Offset)
    // d0 <- d0 + a0*b0
    0 + a0*b0        bpMuladd256(d, dOffset, a, aOffset, b, bOffset, tmp, t3Offset)
    // d1 <- d1 + a1*b1
    1 + a1*b1        bpMuladd256(d, dOffset + byteLen, a, aOffset + halfByteLen, b, bOffset + halfByteLen, tmp, t3Offset)
    // t1 <- t1 + d0 + d1 = a0*b1 + a1*b0
    1 + a1*b0        bpXor512(tmp, t1Offset, tmp, t1Offset, d, dOffset)
    bpXor512(tmp, t1Offset, tmp, t1Offset, d, dOffset + byteLen)
    // d <- d + (x^{n/2})*t1: d[32:96] ⊕= t1[0:64]
    t1[0:64]        bpXor512(d, dOffset + halfByteLen, d, dOffset + halfByteLen, tmp, t1Offset)
    }

    static public func bytesToLong(bytes: Array<Int8>, offset: Int64): Int64 {
    let value: Int64 = 0
    for (i in 0..8) {
        value |= ((long)(bytes[offset + i] & 0xFF)) << (i * 8)
    }
    return value
    }

    static public func longToBytes(value: Int64, bytes: Array<Int8>, offset: Int64) {
    for (i in 0..8) {
        bytes[offset + i] = (byte)((value >> (i * 8)) & 0xFF)
    }
    }

    static public func enc32le(dst: Array<Int8>, dstOffset: Int64, x: Int64) {
    dst[dstOffset] = (byte)(x & 0xFF)
    dst[dstOffset + 1] = (byte)((x >>> 8) & 0xFF)
    dst[dstOffset + 2] = (byte)((x >>> 16) & 0xFF)
    dst[dstOffset + 3] = (byte)((x >>> 24) & 0xFF)
    }

    static public func dec64le(src: Array<Int8>, srcOffset: Int64): Int64 {
    return ((long)(src[srcOffset] & 0xFF)) |            ((long)(src[srcOffset + 1] & 0xFF) << 8) |            ((long)(src[srcOffset + 2] & 0xFF) << 16) |            ((long)(src[srcOffset + 3] & 0xFF) << 24) |            ((long)(src[srcOffset + 4] & 0xFF) << 32) |            ((long)(src[srcOffset + 5] & 0xFF) << 40) |            ((long)(src[srcOffset + 6] & 0xFF) << 48) |            ((long)(src[srcOffset + 7] & 0xFF) << 56)
    }

    static public func dec16le(src: Array<Int8>, srcOffset: Int64): Int64 {
    return (src[srcOffset] & 0xFF) |            ((src[srcOffset + 1] & 0xFF) << 8)
    }

    public func sigGauss(logn: Int64, scExtra: SHAKEDigest, x: Array<Int8>, xOffset: Int64, t: Array<Int8>, tOffset: Int64): Int64 {
    // Select tables based on security level
    ty level        short[] tabHi
    var tabLo: Array<Int64>
    int hiLen, loLen
    match (logn)        {
        case 8:
            tabHi = SIG_GAUSS_HI_HAWK_256;
            tabLo = SIG_GAUSS_LO_HAWK_256;
            hiLen = SG_MAX_HI_HAWK_256;
            loLen = SG_MAX_LO_HAWK_256;
            break;
        case 9:
            tabHi = SIG_GAUSS_HI_HAWK_512;
            tabLo = SIG_GAUSS_LO_HAWK_512;
            hiLen = SG_MAX_HI_HAWK_512;
            loLen = SG_MAX_LO_HAWK_512;
            break;
        case 10:
            tabHi = SIG_GAUSS_HI_HAWK_1024;
            tabLo = SIG_GAUSS_LO_HAWK_1024;
            hiLen = SG_MAX_HI_HAWK_1024;
            loLen = SG_MAX_LO_HAWK_1024;
            break;
        default:
            throw new IllegalArgumentException("Unsupported logn: " + logn) {
    }
    let n: Int64 = 1 << logn
    let seed: Array<Int8> = Array<Int8>(41)
    let tmp: Array<Int8> = Array<Int8>(40)
    // Get 40 random bytes from RNG
    from RNG        random.nextBytes(tmp)
    Array::copyOf(tmp,  tmp.size)
    let sn: Int64 = 0
    // squared norm
    for (j in 0..4) {
        var sc: SHAKEDigest
        if (scExtra != null)            {
                sc = new SHAKEDigest(scExtra) {
        }
        else            {
                sc = new SHAKEDigest(256);
            }
        // Set instance identifier and inject seed
        d inject seed            seed[40] = (byte)j
        sc.update(seed, 0, 41)
        // For SHAKEDigest, we don't need explicit flip - just start reading
        start reading            byte[] buffer = new byte[40]
        for (u in 0..(n << 1)) {
            // Extract 40 bytes from SHAKE
            sc.doOutput(buffer, 0, 40)
            for (k in 0..4) {
                let v: Int64 = u + (j << 2) + k
                let lo: Int64 = dec64le(buffer, k * 8)
                let hi: Int64 = dec16le(buffer, 32 + k * 2)
                // Extract sign bit
                // Extract sign bit
                let neg: Int64 = (-(lo >>> 63)).toInt64()
                lo &= 0x7FFFFFFFFFFFFFFFL
                hi &= 0x7FFF
                // Get parity bit from t
                Get parity bit from t                    int tByteIndex = tOffset + (v >>> 3)
                let tBitIndex: Int64 = v & 7
                let pbit: Int64 = (t[tByteIndex] >>> tBitIndex) & 1
                let pOdd: Int64 = -pbit
                let pOddw: Int64 = pOdd.toInt64()
                let r: Int64 = 0
                // Process high table
                // Process high table
                for (i in 0..hiLen) {
                    let tlo0: Int64 = tabLo[i]
                    let tlo1: Int64 = tabLo[i + 1]
                    let tlo: Int64 = tlo0 ^ (pOdd & (tlo0 ^ tlo1))
                    let thi0: Int64 = tabHi[i] & 0xFFFF
                    let thi1: Int64 = tabHi[i + 1] & 0xFFFF
                    let thi: Int64 = thi0 ^ (pOddw & (thi0 ^ thi1))
                    // Calculate carry and update r
                    culate carry and update r                        long diff = lo - tlo
                    let cc: Int64 = (diff >>> 63).toInt64()
                    // Carry from low comparison
                    let diffHi: Int64 = hi - thi - cc
                    r += (diffHi >>> 31)
                    // Add 1 if hi < (thi + cc)
                }
                // Process low table for remaining entries
                for remaining entries                    int hinz = (hi - 1) >>> 31
                // 0 if hi == 0, -1 if hi > 0
                for (i in 0..loLen) {
                    let tlo0: Int64 = tabLo[i]
                    let tlo1: Int64 = tabLo[i + 1]
                    let tlo: Int64 = tlo0 ^ (pOdd & (tlo0 ^ tlo1))
                    let diff: Int64 = lo - tlo
                    let cc: Int64 = (diff >>> 63).toInt64()
                    r += hinz & cc
                    // Only add if hi > 0
                }
                // Multiply by 2 and apply parity
                by 2 and apply parity                    r = (r << 1) - pOddw
                // Apply sign bit
                // Apply sign bit
                r = (r ^ neg) - neg
                // Store as signed byte
                Store as signed byte                    x[xOffset + v] = (byte)r
                sn += r * r
            }
        }
        }

        return sn
    }
    }

    static public func getGaussianTable(logn: Int64): GaussianTable {
    match (logn)        {
        case 8:
            return new GaussianTable(SIG_GAUSS_HI_HAWK_256, SIG_GAUSS_LO_HAWK_256);
        case 9:
            return new GaussianTable(SIG_GAUSS_HI_HAWK_512, SIG_GAUSS_LO_HAWK_512);
        case 10:
            return new GaussianTable(SIG_GAUSS_HI_HAWK_1024, SIG_GAUSS_LO_HAWK_1024);
        default:
            throw new IllegalArgumentException("Unsupported logn: " + logn +
                ". Supported values are 8, 9, 10.") {
    }
    }

    public func sigGaussAlt(logn: Int64, x: Array<Int8>, xOffset: Int64, t: Array<Int8>, tOffset: Int64): Int64 {
    // Get the appropriate Gaussian tables
    n tables        GaussianTable table = getGaussianTable(logn)
    let tabHi: Array<Int16> = table.hiTable
    let tabLo: Array<Int64> = table.loTable
    let hiLen: Int64 = table.hiLength
    let loLen: Int64 = table.loLength
    let n: Int64 = 1 << logn
    let sn: Int64 = 0
    // squared norm
    // Process in blocks of 16 samples
    6 samples        for (int u = 0; u < (n << 1); u += 16)        {
            // Buffer for 160 bytes (20 * 8 bytes)
            byte[] buf = new byte[160];
            random.nextBytes(buf);

            for (int j = 0; j < 4; j++)
            {
                for (int k = 0; k < 4; k++)
                {
                    int v = u + (j << 2) + k;

                    // Calculate offsets for low and high parts
                    int loOffset = (j << 3) + (k << 5); // j*8 + k*32
                    int hiOffset = (j << 3) + 128 + (k << 1); // j*8 + 128 + k*2

                    long lo = dec64le(buf, loOffset);
                    int hi = dec16le(buf, hiOffset);

                    // Extract sign bit
                    int neg = (int)(-(lo >>> 63));
                    lo &= 0x7FFFFFFFFFFFFFFFL;
                    hi &= 0x7FFF;

                    // Get parity bit from t
                    int tByteIndex = tOffset + (v >>> 3);
                    int tBitIndex = v & 7;
                    int pbit = (t[tByteIndex] >>> tBitIndex) & 1;
                    long pOdd = -pbit;
                    int pOddw = (int)pOdd;

                    int r = 0;

                    // Process high table (entries with both hi and lo thresholds)
                    for (int i = 0; i < hiLen; i += 2)
                    {
                        long tlo0 = tabLo[i];
                        long tlo1 = tabLo[i + 1];
                        long tlo = tlo0 ^ (pOdd & (tlo0 ^ tlo1));

                        int thi0 = tabHi[i] & 0xFFFF;
                        int thi1 = tabHi[i + 1] & 0xFFFF;
                        int thi = thi0 ^ (pOddw & (thi0 ^ thi1));

                        // Calculate carry from low comparison
                        long diffLo = lo - tlo;
                        int cc = (int)(diffLo >>> 63); // 1 if lo < tlo, 0 otherwise

                        // Calculate difference for high part
                        int diffHi = hi - thi - cc;

                        // Add 1 if hi < (thi + cc), i.e., if diffHi is negative
                        r += (diffHi >>> 31);
                    }

                    // Process low table (entries with only lo thresholds)
                    int hinz = (hi - 1) >>> 31; // 0 if hi == 0, 0xFFFFFFFF if hi > 0
                    for (int i = hiLen; i < loLen; i += 2)
                    {
                        long tlo0 = tabLo[i];
                        long tlo1 = tabLo[i + 1];
                        long tlo = tlo0 ^ (pOdd & (tlo0 ^ tlo1));

                        long diffLo = lo - tlo;
                        int cc = (int)(diffLo >>> 63); // 1 if lo < tlo, 0 otherwise

                        // Only add if hi > 0 (hinz is -1 when hi > 0)
                        r += hinz & cc;
                    }

                    // Multiply by 2 and apply parity
                    r = (r << 1) - pOddw;

                    // Apply sign bit: if neg is -1, then r = -r
                    r = (r ^ neg) - neg;

                    // Store as signed byte and update squared norm
                    x[xOffset + v] = (byte)r;
                    sn += r * r;
                }
            }
        }
    return sn
    }

    public func mq18433PolySetSmall(logn: Int64, d: Array<Int16>, dOffset: Int64, a: Array<Int8>, aOffset: Int64) {
    let n: Int64 = 1 << logn
    for (u in 0..n) {
        d[dOffset + u] = mq18433SetSmall(a[aOffset + u])
    }
    }

    public func mq18433PolySetSmallInplaceLow(logn: Int64, d: Array<Int16>, dOffset: Int64) {
    let n: Int64 = 1 << logn
    let u: Int64 = n
    // Process from the end to avoid overwriting data we haven't read yet
    read yet        while (u > 0)        {
            u -= 2;

            // Read packed bytes from the first half of the array
            int packedIndex = dOffset + (u >> 1);
            int packedValue = d[packedIndex] & 0xFFFF;

            // Extract the two bytes
            byte x0 = (byte)(packedValue & 0xFF);
            byte x1 = (byte)((packedValue >> 8) & 0xFF);

            // Convert to mod q and store in the full array
            d[dOffset + u] = mq18433SetSmall(x0);
            d[dOffset + u + 1] = mq18433SetSmall(x1);
        }
    }

    public func mq18433SetSmall(x: Int8): Int16 {
    // C formula: uint32_t y = (uint32_t)-x; y += Q & (y >> 16); return Q - y;
    n Q - y
    // This returns values in [1..Q] where Q represents 0 mod Q.
    0 mod Q.        int xInt = (int)x
    // sign-extend byte to int
    let y: Int64 = -xInt
    // same bit pattern as C's (uint32_t)-x
        y += Q & (y >>> 16); // unsigned right shift to detect negative (large unsigned) values
        return (short)(Q - y);
    }

    public func mq18433SetSmallSafe(x: Int8): Int16 {
    let value: Int64 = x
    // For negative values, add q to get into positive range
    ive range        if (value < 0)        {
            value += Q;
        }
    return value.toInt16()
    }

    public func mq18433PolySetSmallBatch(logn: Int64, dArray: Array<Array<Int16>>, dOffsets: Array<Int64>, aArray: Array<Array<Int8>>, aOffsets: Array<Int64>) {
    for (i in 0..dArray.size) {
        mq18433PolySetSmall(logn, dArray[i], dOffsets[i], aArray[i], aOffsets[i])
    }
    }

    public func mq18433PolySetSmallInplaceLowBatch(logn: Int64, dArray: Array<Array<Int16>>, dOffsets: Array<Int64>) {
    for (i in 0..dArray.size) {
        mq18433PolySetSmallInplaceLow(logn, dArray[i], dOffsets[i])
    }
    }

    public func mq18433PolySetSmallInplaceHigh(logn: Int64, d: Array<Int16>, dOffset: Int64) {
    let n: Int64 = 1 << logn
    let hn: Int64 = n >> 1
    // half n
    for (u in 0..n) {
        // Read packed bytes from the high half of the array
        let packedIndex: Int64 = dOffset + hn + (u >> 1)
        let packedValue: Int64 = d[packedIndex] & 0xFFFF
        // Extract the two bytes
        the two bytes            byte x0 = (byte)(packedValue & 0xFF)
        let x1: Int8 = ((packedValue >> 8) & 0xFF).toInt8()
        // Convert to mod q and store in the low half of the array
        of the array            d[dOffset + u] = mq18433SetSmall(x0)
        d[dOffset + u + 1] = mq18433SetSmall(x1)
    }
    }

    public func mq18433NTT(logn: Int64, a: Array<Int16>, aOffset: Int64) {
    if (logn == 0) {
        return
    }
    let t: Int64 = 1 << logn
    for (lm in 0..logn) {
        let m: Int64 = 1 << lm
        let ht: Int64 = t >> 1
        let v0: Int64 = 0
        for (u in 0..m) {
            let s: Int64 = GM[u + m] & 0xFFFF
            // NTT root
            for (v in 0..ht) {
                let k1: Int64 = aOffset + v0 + v
                let k2: Int64 = k1 + ht
                let x1: Int64 = a[k1] & 0xFFFF
                let x2: Int64 = a[k2] & 0xFFFF
                // Montgomery multiplication
                gomery multiplication                    int x2_monty = mq18433MontyMul(x2, s)
                // Butterfly operation
                / Butterfly operation                    a[k1] = (short)mq18433Add(x1, x2_monty)
                a[k2] = (short)mq18433Sub(x1, x2_monty)
            }
            v0 += t
        }
        t = ht
    }
    }

    public func mq18433NTTSafe(logn: Int64, a: Array<Int16>, aOffset: Int64) {
    if (logn == 0) {
        return
    }
    let n: Int64 = 1 << logn
    let t: Int64 = n
    for (lm in 0..logn) {
        let m: Int64 = 1 << lm
        let ht: Int64 = t >> 1
        if (GM.size < m * 2)            {
                throw new IllegalArgumentException("GM table too small for logn=" + logn) {
        }
        for (u in 0..m) {
            let s: Int64 = GM[u + m] & 0xFFFF
            for (v in 0..ht) {
                let baseIndex: Int64 = u * t
                let k1: Int64 = aOffset + baseIndex + v
                let k2: Int64 = k1 + ht
                // Bounds checking
                // Bounds checking
                if (k1 >= a.size || k2 >= a.size)                    {
                        throw new ArrayIndexOutOfBoundsException(
                            "NTT indices out of bounds: k1=" + k1 + ", k2=" + k2) {
                }
                let x1: Int64 = a[k1] & 0xFFFF
                let x2: Int64 = a[k2] & 0xFFFF
                let x2_monty: Int64 = mq18433MontyMul(x2, s)
                a[k1] = (short)mq18433Add(x1, x2_monty)
                a[k2] = (short)mq18433Sub(x1, x2_monty)
            }
        }
        t = ht
    }
    }

    public func mq18433MontyMul(x: Int64, y: Int64): Int64 {
    return mq18433MontyRed(x * y)
    }

    public func mq18433MontyRed(x: Int64): Int64 {
    let step1: Int64 = ((long)x * Q0I).toInt64()
    let step2: Int64 = (step1 >>> 16) * Q
    let result: Int64 = (step2 >>> 16) + 1
    let nonzero: Int64 = -((x | -x) >>> 31)
    // -1 if x != 0, 0 if x == 0
    return result & nonzero
    }

    public func mq18433Add(x: Int64, y: Int64): Int64 {
    let d: Int64 = Q - (x + y)
    d += Q & (d >> 16)
    return Q - d
    }

    public func mq18433Sub(x: Int64, y: Int64): Int64 {
    let d: Int64 = y - x
    d += Q & (d >> 16)
    return Q - d
    }

    public func computeQ0I(): Int64 {
    // Extended Euclidean algorithm to find modular inverse
    inverse        int r0 = Q
    let r1: Int64 = 1 << 16
    let t0: Int64 = 0
    let t1: Int64 = 1
    while (r1 != 0) {
        let quotient: Int64 = r0 / r1
        let temp: Int64 = r1
        r1 = r0 - quotient * r1
        r0 = temp
        temp = t1
        t1 = t0 - quotient * t1
        t0 = temp
    }
    if (r0 != 1)        {
            throw new ArithmeticException("Modular inverse doesn't exist") {
    }
    // t0 is the modular inverse, return -t0 mod 2^16
    mod 2^16        return (-t0) & 0xFFFF
    }

    public func mq18433INTT(logn: Int64, a: Array<Int16>, aOffset: Int64) {
    if (logn == 0) {
        return
    }
    let t: Int64 = 1
    for (lm in 0..logn) {
        let hm: Int64 = 1 << (logn - 1 - lm)
        let dt: Int64 = t << 1
        let v0: Int64 = 0
        for (u in 0..hm) {
            let s: Int64 = HawkParameters.iGM[u + hm] & 0xFFFF
            for (v in 0..t) {
                let k1: Int64 = aOffset + v0 + v
                let k2: Int64 = k1 + t
                let x1: Int64 = a[k1] & 0xFFFF
                let x2: Int64 = a[k2] & 0xFFFF
                a[k1] = (short)mq18433Half(mq18433Add(x1, x2))
                a[k2] = (short)mq18433MontyMul(s, mq18433Sub(x1, x2))
            }
            v0 += dt
        }
        t = dt
    }
    }

    static public func modInverse(a: Int64, mod: Int64): Int64 {
    let t: Int64 = 0, newT = 1
    let r: Int64 = mod, newR = a
    while (newR != 0) {
        let quotient: Int64 = r / newR
        let temp: Int64 = newT
        newT = t - quotient * newT
        t = temp
        temp = newR
        newR = r - quotient * newR
        r = temp
    }
    if (r > 1)        {
            throw new ArithmeticException(a + " is not invertible mod " + mod) {
    }
    if (t < 0) {
        t += mod
    }
    return t
    }

    public func mq18433ToMonty(x: Int64): Int64 {
    return mq18433MontyRed(x * R2)
    }

    public func mq18433INTTWithScaling(logn: Int64, a: Array<Int16>, aOffset: Int64) {
    mq18433INTT(logn, a, aOffset)
    }

    public func mq18433Half(x: Int64): Int64 {
    return (x + (Q & -(x & 1))) >> 1
    }

    public func mq18433HalfMonty(x: Int64): Int64 {
    // 2^{-1} mod Q = (Q + 1) / 2 since Q is prime and odd
    and odd        int inv2 = (Q + 1) >> 1
    return mq18433MontyMul(x, inv2)
    }

    public func computeR2(): Int64 {
    let r: Int64 = 1L << 16
    // 2^16
    let r2: Int64 = r * r
    // (2^16)^2
    return (r2 % Q).toInt64()
    }

    static public func mq18433PolySnorm(logn: Int64, d: Array<Int16>, dOffset: Int64) {
    let n: Int64 = 1 << logn
    for (u in 0..n) {
        d[dOffset + u] = (short)mq18433Snorm(d[dOffset + u] & 0xFFFF)
    }
    }

    static public func mq18433Snorm(x: Int64): Int64 {
    let mask: Int64 = ((Q >> 1) - x) >> 31
    // -1 if x > Q/2, 0 otherwise
    return x - (Q & mask)
    }

    static public func mq18433SnormSafe(x: Int64): Int64 {
    x %= Q
    if (x > Q / 2) {
        return x - Q
    }
    else if (x < -(Q / 2))        {
            return x + Q;
        }
    else        {
            return x;
        }
    }

    static public func polySymBreak(logn: Int64, s: Array<Int16>, sOffset: Int64): Int64 {
    // Matches C's poly_symbreak exactly:
    //   returns 0 if polynomial is all-zero
    //   returns 1 if first non-zero coefficient is positive
    //   returns -1 (= 0xFFFFFFFF as uint32) if first non-zero coefficient is negative
    // The caller uses ~tbmask(r-1) to decide negation:
    //   r=0:  tbmask(-1)= -1, ~(-1)=0   -> no negation
    //   r=1:  tbmask(0) =  0, ~0  =-1   -> negate (positive first coeff -> negate)
    //   r=-1: tbmask(-2)= -1, ~(-1)=0   -> no negation (negative first coeff)
    exactly:all-zeropositivenegativeegation:negation negate)t coeff)        int n = 1 << logn;        int r = 0;        int c = 0xFFFFFFFF; // Mask for tracking first non-zero        for (int u = 0; u < n; u++)        {
            int x = s[sOffset + u];
            int nz = c & HawkEngine.tbmask(x | -x); // Non-zero mask
            c &= ~nz; // Clear the bit for this coefficient
            r |= nz & (HawkEngine.tbmask(x) | 1); // r=1 if positive, r=-1 if negative
        }
    // Return raw r (same bit pattern as C's uint32_t return value):
    //   0 = all-zero, 1 = positive first coeff, -1 (=0xFFFFFFFF) = negative first coeff
    n value):st coeff        return r
    }

    static public func polySymBreakExplicit(logn: Int64, s: Array<Int16>, sOffset: Int64): Int64 {
    let n: Int64 = 1 << logn
    for (u in 0..n) {
        let coeff: Int64 = s[sOffset + u]
        if (coeff != 0) {
            return (if(coeff > 0) { 1 } else { -1 })
        }
    }
    return 0
    }

    static public func encodeSig(logn: Int64, sig: Array<Int8>, sigOffset: Int64, sigLen: Int64, salt: Array<Int8>, saltOffset: Int64, saltLen: Int64, s1: Array<Int16>, s1Offset: Int64): Bool {
    let n: Int64 = 1 << logn
    let low: Int64 = (if((logn == 10)) { 6 } else { 5 })
    let bufOffset: Int64 = sigOffset
    let remainingLen: Int64 = sigLen
    // Check minimal size, including at least n bits for the variable part
    able part        int minSize = saltLen + ((low + 2) << (logn - 3))
    if (remainingLen < minSize) {
        return false
    }
    // 1. Copy salt
    Copy salt        Array::copyOf(salt,  saltLen)
    bufOffset += saltLen
    remainingLen -= saltLen
    // 2. Sign bits (1 bit per coefficient)
    fficient)        for (int u = 0
    u < n
    u += 8)        {
            int x = 0;
            for (int v = 0; v < 8; v++)
            {
                int signBit = (s1[s1Offset + u + v] >> 15) & 1;
                x |= signBit << v;
            }
            sig[bufOffset + (u >> 3)] = (byte)x;
        }
    // 3. Fixed-size parts (low bits of absolute values)
    bufOffset += (n >> 3);        remainingLen -= (n >> 3);e values)        int lowMask = (1 << low) - 1;        for (int u = 0; u < n; u += 8)        {
            long x = 0;
            for (int v = 0, shift = 0; v < 8; v++, shift += low)
            {
                int w = s1[s1Offset + u + v];
                int mask = HawkEngine.tbmask(w);
                w ^= mask; // Absolute value
                x |= (long)(w & lowMask) << shift;
            }

            // Write bytes (little-endian)
            for (int i = 0; i < low; i++)
            {
                if (remainingLen <= 0)
                {
                    return false;
                }
                sig[bufOffset++] = (byte)(x & 0xFF);
                x >>>= 8;
            }
        }
    // 4. Variable-size parts (remaining bits using unary-like encoding)
    remainingLen -= low << (logn - 3);encoding)        int acc = 0;        int accLen = 0;        for (int u = 0; u < n; u++)        {
            int w = s1[s1Offset + u];
            int mask = HawkEngine.tbmask(w);
            w ^= mask; // Absolute value
            int k = w >>> low; // Remaining bits after low bits

            // Unary encoding: k zeros followed by a one
            acc |= 1 << (accLen + k);
            accLen += 1 + k;

            // Flush complete bytes
            while (accLen >= 8)
            {
                if (remainingLen <= 0)
                {
                    return false;
                }
                sig[bufOffset++] = (byte)(acc & 0xFF);
                remainingLen--;
                acc >>>= 8;
                accLen -= 8;
            }
        }
    // Flush remaining bits
    ning bits        if (accLen > 0)        {
            if (remainingLen <= 0)
            {
                return false;
            }
            sig[bufOffset++] = (byte)(acc & 0xFF);
            remainingLen--;
        }
    // 5. Padding with zeros
    ith zeros        for (int i = 0; i < remainingLen; i++)        {
            sig[bufOffset + i] = 0;
        }
    return true
    }

    public func signFinishInner(logn: Int64, useShake: Int64, sig: Array<Int8>, scData: SHAKEDigest, priv: Array<Int8>, privLen: Int64, tmp: Array<Int8>, tmpLen: Int64): Int64 {
    // Ensure proper alignment for 64-bit access
    t access        if (tmpLen < 7)        {
            return 0;
        }
    if (logn < 8 || logn > 10) {
        return 0
    }
    // Align temporary buffer for 64-bit access
    it access        int utmp1 = 0
    let utmp2: Int64 = (utmp1 + 7) & ~7
    tmpLen -= (int)(utmp2 - utmp1)
    if (tmpLen < (6 << logn)) {
        return 0
    }
    // Check private key format
    ey format        boolean privDecoded
    let expectedPrivSize: Int64 = HAWK_PRIVKEY_SIZE(logn)
    let expectedDecodedSize: Int64 = HAWK_PRIVKEY_DECODED_SIZE(logn)
    if (privLen == expectedPrivSize) {
        privDecoded = false
    }
    else if (privLen == expectedDecodedSize)        {
            privDecoded = true;
        }
    else        {
            return 0;
        }
    // Hawk parameters
    arameters        int n = 1 << logn
    var saltLen: Int64
    var maxXnorm: Int64
    match (logn) {
        case 8 =>
        saltLen = 14;
            maxXnorm = 2223
        case 9 =>
        saltLen = 24;
            maxXnorm = 8317
        case 10 =>
        saltLen = 40;
            maxXnorm = 20218
    }
    let seedLen: Int64 = 8 + (1 << (logn - 5))
    let hpubLen: Int64 = 1 << (logn - 4)
    // Memory layout in tmp buffer
    mp buffer        int offset = 0
    let g: Array<Int8> = Array<Int8>(n)
    let ww: Array<Int8> = Array<Int8>(2 * n)
    let x0: Array<Int8> = Array<Int8>(2 * n)
    let x1: Array<Int8> = Array<Int8>(n)
    let f: Array<Int8> = Array<Int8>(n)
    // Re-expand the private key
    ivate key        byte[] F2, G2
    var hpub: Array<Int8>
    if (privDecoded)        {
            // Use the decoded private key directly
            Array::copyOf(priv,  n);
            Array::copyOf(priv,  n);
            F2 = new byte[n >> 3];
            G2 = new byte[n >> 3];
            hpub = new byte[hpubLen];
            Array::copyOf(priv,  n >> 3);
            Array::copyOf(priv,  n >> 3);
            Array::copyOf(priv, 2 * n + 2 * (n >> 3), hpub, 0, hpubLen) {
    }
    else        {
            // Regenerate f and g from seed
            byte[] seed = new byte[seedLen];
            Array::copyOf(priv,  seedLen);
            HawkEngine.Hawk_regen_fg(logn, f, 0, g, 0, seed);
            Array::copyOf(seed,  seedLen);
            F2 = new byte[n >> 3];
            G2 = new byte[n >> 3];
            hpub = new byte[hpubLen];
            Array::copyOf(priv,  n >> 3);
            Array::copyOf(priv,  n >> 3);
            Array::copyOf(priv,  hpubLen);
        }
    // Compute hm = SHAKE256(message || hpub)
    // Copy the state from scData if needed (BouncyCastle doesn't support cloning directly)
    // For now, we'll assume scData contains the message hash state
    || hpub)        byte[] hm = new byte[64];directly)sh state        scData.update(hpub, 0, hpubLen);        scData.doFinal(hm, 0, hm.size);        for (int attempt = 0; ; attempt += 2)        {
            // Temporary buffers within ww
            int t0Offset = 0;
            int t1Offset = t0Offset + (n >> 3);
            int h0Offset = t1Offset + (n >> 3);
            int h1Offset = h0Offset + (n >> 3);
            int f2Offset = h1Offset + (n >> 3);
            int g2Offset = f2Offset + (n >> 3);
            int xxOffset = g2Offset + (n >> 3);

            // Generate salt
            byte[] salt = new byte[saltLen];
            random.nextBytes(salt);

            if (useShake != 0)
            {
                byte[] tbuf = new byte[4];
                enc32le(tbuf, 0, attempt);

                SHAKEDigest saltShake = new SHAKEDigest(256);
                saltShake.update(hm, 0, hm.size);

                if (privDecoded)
                {
                    saltShake.update(priv, 0, n * 2);
                }
                else
                {
                    saltShake.update(priv, 0, seedLen);
                }

                saltShake.update(tbuf, 0, tbuf.size);
                saltShake.update(salt, 0, saltLen);
                saltShake.doFinal(salt, 0, saltLen);
            }

            // Compute h = SHAKE256(hm || salt)
            SHAKEDigest hShake = new SHAKEDigest(256);
            hShake.update(hm, 0, hm.size);
            hShake.update(salt, 0, saltLen);
            hShake.doFinal(ww, h0Offset, n >> 2);

            // Extract low bits and compute t = B*h (mod 2)
            byte[] f2 = new byte[n >> 3];
            byte[] g2 = new byte[n >> 3];
            extract_lowbit(logn, f2, f);
            extract_lowbit(logn, g2, g);

            basisM2Mul(logn,
                ww, t0Offset, ww, t1Offset,  // t0, t1
                ww, h0Offset, ww, h1Offset,  // h0, h1
                f2, 0, g2, 0,               // f2, g2
                F2, 0, G2, 0,               // F2, G2
                tmp, xxOffset);              // tmp space

            // Sample x using Gaussian distribution
            int xsn;
            if (useShake != 0)
            {
                byte[] tbuf = new byte[4];
                enc32le(tbuf, 0, attempt + 1);

                SHAKEDigest gaussShake = new SHAKEDigest(256);
                gaussShake.update(hm, 0, hm.size);

                if (privDecoded)
                {
                    gaussShake.update(priv, 0, n * 2);
                }
                else
                {
                    gaussShake.update(priv, 0, seedLen);
                }

                gaussShake.update(tbuf, 0, tbuf.size);

                xsn = sigGauss(logn, gaussShake, x0, 0, ww, t0Offset);
            }
            else
            {
                xsn = sigGaussAlt(logn, x0, 0, ww, t0Offset);
            }

            // Reject if squared norm is too large
            if (xsn > maxXnorm)
            {
                if (!privDecoded)
                {
                    HawkEngine.Hawk_regen_fg(logn, f, 0, g, 0, priv);
                }
                continue;
            }

            // Compute s1 = f*x1 - g*x0 using NTT over Q=18433
            short[] w1 = new short[n];
            short[] w2 = new short[n];
            short[] w3 = new short[n];

            // w1 <- g*x0 in NTT domain
            mq18433PolySetSmall(logn, w1, 0, g, 0);
            mq18433PolySetSmall(logn, w2, 0, x0, 0);
            mq18433NTT(logn, w1, 0);
            mq18433NTT(logn, w2, 0);
            for (int u = 0; u < n; u++)
            {
                w1[u] = (short)mq18433MontyMul(w1[u] & 0xFFFF, w2[u] & 0xFFFF);
            }

            // w3 <- f*x1 - g*x0, then INTT to get polynomial
            mq18433PolySetSmall(logn, w2, 0, x0, n);  // x1 = x0[n..2n-1]
            mq18433PolySetSmall(logn, w3, 0, f, 0);
            mq18433NTT(logn, w2, 0);
            mq18433NTT(logn, w3, 0);
            for (int u = 0; u < n; u++)
            {
                w3[u] = (short)mq18433ToMonty(mq18433Sub(
                    mq18433MontyMul(w2[u] & 0xFFFF, w3[u] & 0xFFFF),
                    w1[u] & 0xFFFF));
            }
            mq18433INTT(logn, w3, 0);
            mq18433PolySnorm(logn, w3, 0);

            short[] s1 = w3;

            int ps = polySymBreak(logn, s1, 0);
            int lim = 1 << ((logn == 10) ? 10 : 9);
            int nm = ~HawkEngine.tbmask(ps - 1);

            byte[] h1buf = new byte[n >> 3];
            Array::copyOf(ww,  n >> 3);

            // Per-coefficient bounds check is constant-time across all u: an
            // early-exit break would leak (via timing) the index of the first
            // out-of-range coefficient on rejected signing attempts. We scan
            // every coefficient unconditionally and accumulate the reject flag
            // via mask. On the accepted path s1[] ends with the same bytes as
            // the early-exit version; on a rejected path s1[] is overwritten
            // beyond the original break point but then discarded by the retry,
            // so the released signature is byte-identical.
            int reject = 0;
            for (int u = 0; u < n; u++)
            {
                int z = s1[u];
                z = ((z ^ nm) - nm) + ((h1buf[u >> 3] >> (u & 7)) & 1);
                int y = z >> 1;

                // -1 if y < -lim or y >= lim, 0 otherwise
                int outOfRange = ((y + lim) >> 31) | ((lim - 1 - y) >> 31);
                reject |= outOfRange;
                s1[u] = (short)y;
            }

            if (reject != 0)
            {
                if (!privDecoded)
                {
                    HawkEngine.Hawk_regen_fg(logn, f, 0, g, 0, priv);
                }
                continue;
            }

            // Encode signature
            int sigLen = HAWK_SIG_SIZE(logn);
            if (encodeSig(logn, tmp, 0, sigLen, salt, 0, saltLen, s1, 0))
            {
                if (sig != null)
                {
                    Array::copyOf(tmp,  sigLen);
                }
                return 1;
            }

            if (!privDecoded)
            {
                HawkEngine.Hawk_regen_fg(logn, f, 0, g, 0, priv);
            }
        }
    }

    static public func HAWK_PRIVKEY_SIZE(logn: Int64): Int64 {
    let n: Int64 = 1 << logn
    return 8 + (1 << (logn - 5)) + 2 * (n >> 3) + (n >> 4)
    }

    static public func HAWK_PRIVKEY_DECODED_SIZE(logn: Int64): Int64 {
    let n: Int64 = 1 << logn
    return 2 * n + 2 * (n >> 3) + (n >> 4)
    }

    static public func HAWK_SIG_SIZE(logn: Int64): Int64 {
    return 249 + 306 * (2 >> (10 - logn)) + 360 * (1 >> (10 - logn))
    }

    static public func extract_lowbit(logn: Int64, dst: Array<Int8>, src: Array<Int8>) {
    // Extract the lowest bit of each coefficient
    fficient        int n = 1 << logn
    for (i in 0..n) {
        let val: Int8 = 0
        for (j in 0..8) {
            val |= ((src[i + j] & 1) << j)
        }
        dst[i >> 3] = val
    }
    }

    public func cryptoSign(sm: Array<Int8>, smlen: Array<Int64>, m: Array<Int8>, mlen: Int64, sk: Array<Int8>, logn: Int64): Int64 {
    // Calculate temporary buffer size
    fer size        int tmpSize = hawkTmpSizeSign(logn)
    let tmp: Array<Int8> = Array<Int8>(tmpSize)
    let sc: SHAKEDigest = SHAKEDigest(256)
    // If message is not already in the output buffer, copy it
    , copy it        if (m != sm)        {
            Array::copyOf(m,  (int)mlen);
        }
    // Start the signing process
    g process        hawkSignStart(sc)
    // Inject the message into the shake context
    e context        sc.update(sm, 0, (int)mlen)
    // Sign into a separate buffer, then append to sm after the message
    e message        byte[] sigBuf = new byte[HAWK_SIG_SIZE(logn)]
    let result: Int64 = hawkSignFinish(logn, sigBuf, sc, sk, tmp, tmp.size)
    if (result == 0) {
        return -1; // Signing failed
    }
    Array::copyOf(sigBuf,  sigBuf.size)
    // Calculate total signed message length
    ge length        smlen[0] = mlen + HAWK_SIG_SIZE(logn)
    return 0
    }

    public func sign(message: Array<Int8>, privateKey: Array<Int8>, logn: Int64): Array<Int8> {
    let mlen: Int64 = message.size
    let smlen: Array<Int64> = Array<Int64>(1)
    let sm: Array<Int8> = Array<Int8>(message.size + hawkSigSize(logn))
    // Copy message to the beginning of sm
    ing of sm        Array::copyOf(message,  message.size)
    let result: Int64 = cryptoSign(sm, smlen, message, mlen, privateKey, logn)
    if (result != 0)        {
            throw new IllegalStateException("Signing failed") {
    }
    // Return only the signed message (original message + signature)
    ignature)        return sm
    }

    static public func hawkPrivKeySize(logn: Int64): Int64 {
    let n: Int64 = 1 << logn
    return 8 + (1 << (logn - 5)) + 2 * (n >> 3) + (n >> 4)
    }

    static public func hawkSigSize(logn: Int64): Int64 {
    return HAWK_SIG_SIZE(logn)
    }

    static public func hawkTmpSizeSign(logn: Int64): Int64 {
    // Temporary buffer size for signing operation
    // This should be large enough to hold all intermediate values
    peratione values        int n = 1 << logn
    return 6 * n + 1024
    // Conservative estimate, adjust based on your needs
    }

}