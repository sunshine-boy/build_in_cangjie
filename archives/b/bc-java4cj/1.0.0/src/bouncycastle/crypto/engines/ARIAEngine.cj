// ARIAEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.ARIAEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Bytes
use bouncycastle::util::Pack
use bouncycastle::util::encoders::Hex

class ARIAEngine {

    static public func applyFO(sh: Int64, sl: Int64, M: Array<Int64>): Int64 {
    return (SB1((byte)(sh >>> 56)) & 0xFF) * M[0]             ^ (long)(SB2((byte)(sh >>> 48)) & 0xFF) * M[1]             ^ (long)(SB3((byte)(sh >>> 40)) & 0xFF) * M[2]             ^ (long)(SB4((byte)(sh >>> 32)) & 0xFF) * M[3]             ^ (long)(SB1((byte)(sh >>> 24)) & 0xFF) * M[4]             ^ (long)(SB2((byte)(sh >>> 16)) & 0xFF) * M[5]             ^ (long)(SB3((byte)(sh >>>  8)) & 0xFF) * M[6]             ^ (long)(SB4((byte) sh        ) & 0xFF) * M[7]             ^ (long)(SB1((byte)(sl >>> 56)) & 0xFF) * M[8]             ^ (long)(SB2((byte)(sl >>> 48)) & 0xFF) * M[9]             ^ (long)(SB3((byte)(sl >>> 40)) & 0xFF) * M[10]             ^ (long)(SB4((byte)(sl >>> 32)) & 0xFF) * M[11]             ^ (long)(SB1((byte)(sl >>> 24)) & 0xFF) * M[12]             ^ (long)(SB2((byte)(sl >>> 16)) & 0xFF) * M[13]             ^ (long)(SB3((byte)(sl >>>  8)) & 0xFF) * M[14]             ^ (long)(SB4((byte) sl        ) & 0xFF) * M[15].toInt64()
    }

    static public func applyFE(sh: Int64, sl: Int64, M: Array<Int64>): Int64 {
    return (SB3((byte)(sh >>> 56)) & 0xFF) * M[0]             ^ (long)(SB4((byte)(sh >>> 48)) & 0xFF) * M[1]             ^ (long)(SB1((byte)(sh >>> 40)) & 0xFF) * M[2]             ^ (long)(SB2((byte)(sh >>> 32)) & 0xFF) * M[3]             ^ (long)(SB3((byte)(sh >>> 24)) & 0xFF) * M[4]             ^ (long)(SB4((byte)(sh >>> 16)) & 0xFF) * M[5]             ^ (long)(SB1((byte)(sh >>>  8)) & 0xFF) * M[6]             ^ (long)(SB2((byte) sh        ) & 0xFF) * M[7]             ^ (long)(SB3((byte)(sl >>> 56)) & 0xFF) * M[8]             ^ (long)(SB4((byte)(sl >>> 48)) & 0xFF) * M[9]             ^ (long)(SB1((byte)(sl >>> 40)) & 0xFF) * M[10]             ^ (long)(SB2((byte)(sl >>> 32)) & 0xFF) * M[11]             ^ (long)(SB3((byte)(sl >>> 24)) & 0xFF) * M[12]             ^ (long)(SB4((byte)(sl >>> 16)) & 0xFF) * M[13]             ^ (long)(SB1((byte)(sl >>>  8)) & 0xFF) * M[14]             ^ (long)(SB2((byte) sl        ) & 0xFF) * M[15].toInt64()
    }

    static public func sl2Word(w: Int64): Int64 {
    return ((long)(SB3((byte)(w >>> 56)) & 0xFF) << 56)             | ((long)(SB4((byte)(w >>> 48)) & 0xFF) << 48)             | ((long)(SB1((byte)(w >>> 40)) & 0xFF) << 40)             | ((long)(SB2((byte)(w >>> 32)) & 0xFF) << 32)             | ((long)(SB3((byte)(w >>> 24)) & 0xFF) << 24)             | ((long)(SB4((byte)(w >>> 16)) & 0xFF) << 16)             | ((long)(SB1((byte)(w >>>  8)) & 0xFF) << 8)             | ((long)(SB2((byte) w        ) & 0xFF))
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (!(params instanceof KeyParameter))        {
            throw new IllegalArgumentException(
                "invalid parameter passed to ARIA init - " + params.type.getName()) {
    }
    this.forEncryption = forEncryption
    this.roundKeys = keySchedule(forEncryption, ((KeyParameter)params).getKey())
    let n: Int64 = roundKeys.size
    this.rkHi = new long[n]
    this.rkLo = new long[n]
    for (r in 0..n) {
        rkHi[r] = Pack.bigEndianToLong(roundKeys[r], 0)
        rkLo[r] = Pack.bigEndianToLong(roundKeys[r], 8)
    }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), bitsOfSecurity(), params, Utils.getPurpose(forEncryption)))
    }

    public func getAlgorithmName(): String {
    return "ARIA"
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (roundKeys == null)        {
            throw new IllegalStateException("ARIA engine not initialised") {
    }
    if (inOff > (in.size - BLOCK_SIZE))        {
            throw new DataLengthException("input buffer too short") {
    }
    if (outOff > (out.size - BLOCK_SIZE))        {
            throw new OutputLengthException("output buffer too short") {
    }
    let kh: Array<Int64> = rkHi, kl = rkLo
    let hi: Int64 = Pack.bigEndianToLong(in, inOff)
    let lo: Int64 = Pack.bigEndianToLong(in, inOff + 8)
    let i: Int64 = 0, rounds = kh.size - 3
    while (i < rounds)        {
            // FO: add round key, then fused A(SL1(.))
            long sh = hi ^ kh[i], sl = lo ^ kl[i];
            hi = applyFO(sh, sl, M_HI);
            lo = applyFO(sh, sl, M_LO);
            ++i;

            // FE: add round key, then fused A(SL2(.))
            sh = hi ^ kh[i];
            sl = lo ^ kl[i];
            hi = applyFE(sh, sl, M_HI);
            lo = applyFE(sh, sl, M_LO) {
        ++i
    }
    // Final FO
    Final FO        long sh = hi ^ kh[i], sl = lo ^ kl[i]
    hi = applyFO(sh, sl, M_HI)
    lo = applyFO(sh, sl, M_LO)
    ++i
    // Add round key, SL2 without A, add round key
    round key        sh = hi ^ kh[i]
    sl = lo ^ kl[i]
    hi = sl2Word(sh)
    lo = sl2Word(sl)
    ++i
    hi ^= kh[i]
    lo ^= kl[i]
    Pack.longToBigEndian(hi, out, outOff)
    Pack.longToBigEndian(lo, out, outOff + 8)
    return BLOCK_SIZE
    }

    public func reset() {
    // Empty
    }

    static public func A(z: Array<Int8>) {
    let x0: Int8 = z[0], x1 = z[1], x2 = z[2], x3 = z[3], x4 = z[4], x5 = z[5], x6 = z[6], x7 = z[7], x8 = z[8],            x9 = z[9], x10 = z[10], x11 = z[11], x12 = z[12], x13 = z[13], x14 = z[14], x15 = z[15]
    z[0] = (byte)(x3 ^ x4 ^ x6 ^ x8 ^ x9 ^ x13 ^ x14)
    z[1] = (byte)(x2 ^ x5 ^ x7 ^ x8 ^ x9 ^ x12 ^ x15)
    z[2] = (byte)(x1 ^ x4 ^ x6 ^ x10 ^ x11 ^ x12 ^ x15)
    z[3] = (byte)(x0 ^ x5 ^ x7 ^ x10 ^ x11 ^ x13 ^ x14)
    z[4] = (byte)(x0 ^ x2 ^ x5 ^ x8 ^ x11 ^ x14 ^ x15)
    z[5] = (byte)(x1 ^ x3 ^ x4 ^ x9 ^ x10 ^ x14 ^ x15)
    z[6] = (byte)(x0 ^ x2 ^ x7 ^ x9 ^ x10 ^ x12 ^ x13)
    z[7] = (byte)(x1 ^ x3 ^ x6 ^ x8 ^ x11 ^ x12 ^ x13)
    z[8] = (byte)(x0 ^ x1 ^ x4 ^ x7 ^ x10 ^ x13 ^ x15)
    z[9] = (byte)(x0 ^ x1 ^ x5 ^ x6 ^ x11 ^ x12 ^ x14)
    z[10] = (byte)(x2 ^ x3 ^ x5 ^ x6 ^ x8 ^ x13 ^ x15)
    z[11] = (byte)(x2 ^ x3 ^ x4 ^ x7 ^ x9 ^ x12 ^ x14)
    z[12] = (byte)(x1 ^ x2 ^ x6 ^ x7 ^ x9 ^ x11 ^ x12)
    z[13] = (byte)(x0 ^ x3 ^ x6 ^ x7 ^ x8 ^ x10 ^ x13)
    z[14] = (byte)(x0 ^ x3 ^ x4 ^ x5 ^ x9 ^ x11 ^ x14)
    z[15] = (byte)(x1 ^ x2 ^ x4 ^ x5 ^ x8 ^ x10 ^ x15)
    }

    static public func FE(D: Array<Int8>, RK: Array<Int8>) {
    xor(D, RK)
    SL2(D)
    A(D)
    }

    static public func FO(D: Array<Int8>, RK: Array<Int8>) {
    xor(D, RK)
    SL1(D)
    A(D)
    }

    static public func keyScheduleRound(rk: Array<Int8>, w: Array<Int8>, wr: Array<Int8>, n: Int64) {
    let off: Int64 = n >>> 3, right = n & 7, left = 8 - right
    let hi: Int64 = wr[15 - off] & 0xFF
    for (to in 0..16) {
        let lo: Int64 = wr[(to - off) & 0xF] & 0xFF
        let b: Int64 = (hi << left) | (lo >>> right)
        b ^= (w[to] & 0xFF)
        rk[to] = (byte)b
        hi = lo
    }
    }

    static public func reverseKeys(keys: Array<Array<Int8>>) {
    let length: Int64 = keys.size, limit = length / 2, last = length - 1
    for (i in 0..limit) {
        let t: Array<Int8> = keys[i]
        keys[i] = keys[last - i]
        keys[last - i] = t
    }
    }

    static public func SB1(x: Int8): Int8 {
    return SB1_sbox[x & 0xFF]
    }

    static public func SB2(x: Int8): Int8 {
    return SB2_sbox[x & 0xFF]
    }

    static public func SB3(x: Int8): Int8 {
    return SB3_sbox[x & 0xFF]
    }

    static public func SB4(x: Int8): Int8 {
    return SB4_sbox[x & 0xFF]
    }

    static public func SL1(z: Array<Int8>) {
    z[0] = SB1(z[0])
    z[1] = SB2(z[1])
    z[2] = SB3(z[2])
    z[3] = SB4(z[3])
    z[4] = SB1(z[4])
    z[5] = SB2(z[5])
    z[6] = SB3(z[6])
    z[7] = SB4(z[7])
    z[8] = SB1(z[8])
    z[9] = SB2(z[9])
    z[10] = SB3(z[10])
    z[11] = SB4(z[11])
    z[12] = SB1(z[12])
    z[13] = SB2(z[13])
    z[14] = SB3(z[14])
    z[15] = SB4(z[15])
    }

    static public func SL2(z: Array<Int8>) {
    z[0] = SB3(z[0])
    z[1] = SB4(z[1])
    z[2] = SB1(z[2])
    z[3] = SB2(z[3])
    z[4] = SB3(z[4])
    z[5] = SB4(z[5])
    z[6] = SB1(z[6])
    z[7] = SB2(z[7])
    z[8] = SB3(z[8])
    z[9] = SB4(z[9])
    z[10] = SB1(z[10])
    z[11] = SB2(z[11])
    z[12] = SB3(z[12])
    z[13] = SB4(z[13])
    z[14] = SB1(z[14])
    z[15] = SB2(z[15])
    }

    static public func xor(z: Array<Int8>, x: Array<Int8>) {
    Bytes.xorTo(16, x, z)
    }

    public func bitsOfSecurity(): Int64 {
    return (if(roundKeys.size > 13) { (roundKeys.size > 15 ? 256 } else { 192)            : 128 })
    }

}