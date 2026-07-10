// AESFastEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.AESFastEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Pack

class is {

    static public func shift(r: Int64, shift: Int64): Int64 {
    return (r >>> shift) | (r << -shift)
    }

    static public func FFmulX(x: Int64): Int64 {
    return (((x & m2) << 1) ^ (((x & m1) >>> 7) * m3))
    }

    static public func FFmulX2(x: Int64): Int64 {
    let t0: Int64 = (x & m5) << 2
    let t1: Int64 = (x & m4)
    t1 ^= (t1 >>> 1)
    return t0 ^ (t1 >>> 2) ^ (t1 >>> 5)
    }

    static public func inv_mcol(x: Int64): Int64 {
    int t0, t1
    t0  = x
    t1  = t0 ^ shift(t0, 8)
    t0 ^= FFmulX(t1)
    t1 ^= FFmulX2(t0)
    t0 ^= t1 ^ shift(t1, 16)
    return t0
    }

    static public func subWord(x: Int64): Int64 {
    let i0: Int64 = x, i1 = x >>> 8, i2 = x >>> 16, i3 = x >>> 24
    i0 = S[i0 & 255] & 255
    i1 = S[i1 & 255] & 255
    i2 = S[i2 & 255] & 255
    i3 = S[i3 & 255] & 255
    return i0 | i1 << 8 | i2 << 16 | i3 << 24
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (params instanceof KeyParameter)        {
            WorkingKey = generateWorkingKey(((KeyParameter)params).getKey(), forEncryption);
            this.forEncryption = forEncryption;
            CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), bitsOfSecurity(), params, Utils.getPurpose(forEncryption))) {
        ;
            return
    }
    throw new IllegalArgumentException("invalid parameter passed to AES init - " + params.type.getName())
    }

    public func getAlgorithmName(): String {
    return "AES"
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (WorkingKey == null)        {
            throw new IllegalStateException("AES engine not initialised") {
    }
    if (inOff > (in.size - BLOCK_SIZE))        {
            throw new DataLengthException("input buffer too short") {
    }
    if (outOff > (out.size - BLOCK_SIZE))        {
            throw new OutputLengthException("output buffer too short") {
    }
    if (forEncryption)        {
            encryptBlock(in, inOff, out, outOff, WorkingKey) {
    }
    else        {
            decryptBlock(in, inOff, out, outOff, WorkingKey);
        }
    return BLOCK_SIZE
    }

    public func reset() {
    }

    public func encryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64, KW: Array<Array<Int64>>) {
    let C0: Int64 = Pack.littleEndianToInt(in, inOff +  0)
    let C1: Int64 = Pack.littleEndianToInt(in, inOff +  4)
    let C2: Int64 = Pack.littleEndianToInt(in, inOff +  8)
    let C3: Int64 = Pack.littleEndianToInt(in, inOff + 12)
    let t0: Int64 = C0 ^ KW[0][0]
    let t1: Int64 = C1 ^ KW[0][1]
    let t2: Int64 = C2 ^ KW[0][2]
    // * Fast engine has precomputed rotr(T0, 8/16/24) tables T1/T2/T3.
         *
         * Placing all precomputes in one array requires offsets additions for 8/16/24 rotations but
         * avoids additional array range checks on 3 more arrays (which on HotSpot are more
         * expensive than the offset additions).
    // int r = 1, r0, r1, r2, r3 = C3 ^ KW[0][3];
    int i0, i1, i2, i3
    while (r < ROUNDS - 1) {
        i0 = t0
        i1 = t1 >>> 8
        i2 = t2 >>> 16
        i3 = r3 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        r0 = T[i0] ^ T[256 + i1] ^ T[512 + i2] ^ T[768 + i3] ^ KW[r][0]
        i0 = t1
        i1 = t2 >>> 8
        i2 = r3 >>> 16
        i3 = t0 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        r1 = T[i0] ^ T[256 + i1] ^ T[512 + i2] ^ T[768 + i3] ^ KW[r][1]
        i0 = t2
        i1 = r3 >>> 8
        i2 = t0 >>> 16
        i3 = t1 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        r2 = T[i0] ^ T[256 + i1] ^ T[512 + i2] ^ T[768 + i3] ^ KW[r][2]
        i0 = r3
        i1 = t0 >>> 8
        i2 = t1 >>> 16
        i3 = t2 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        r3 = T[i0] ^ T[256 + i1] ^ T[512 + i2] ^ T[768 + i3] ^ KW[r++][3]
        i0 = r0
        i1 = r1 >>> 8
        i2 = r2 >>> 16
        i3 = r3 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        t0 = T[i0] ^ T[256 + i1] ^ T[512 + i2] ^ T[768 + i3] ^ KW[r][0]
        i0 = r1
        i1 = r2 >>> 8
        i2 = r3 >>> 16
        i3 = r0 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        t1 = T[i0] ^ T[256 + i1] ^ T[512 + i2] ^ T[768 + i3] ^ KW[r][1]
        i0 = r2
        i1 = r3 >>> 8
        i2 = r0 >>> 16
        i3 = r1 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        t2 = T[i0] ^ T[256 + i1] ^ T[512 + i2] ^ T[768 + i3] ^ KW[r][2]
        i0 = r3
        i1 = r0 >>> 8
        i2 = r1 >>> 16
        i3 = r2 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        r3 = T[i0] ^ T[256 + i1] ^ T[512 + i2] ^ T[768 + i3] ^ KW[r++][3]
    }
    i0 = t0
    i1 = t1 >>> 8
    i2 = t2 >>> 16
    i3 = r3 >>> 24
    i0 &= 255
    i1 &= 255
    i2 &= 255
    i3 &= 255
    r0 = T[i0] ^ T[256 + i1] ^ T[512 + i2] ^ T[768 + i3] ^ KW[r][0]
    i0 = t1
    i1 = t2 >>> 8
    i2 = r3 >>> 16
    i3 = t0 >>> 24
    i0 &= 255
    i1 &= 255
    i2 &= 255
    i3 &= 255
    r1 = T[i0] ^ T[256 + i1] ^ T[512 + i2] ^ T[768 + i3] ^ KW[r][1]
    i0 = t2
    i1 = r3 >>> 8
    i2 = t0 >>> 16
    i3 = t1 >>> 24
    i0 &= 255
    i1 &= 255
    i2 &= 255
    i3 &= 255
    r2 = T[i0] ^ T[256 + i1] ^ T[512 + i2] ^ T[768 + i3] ^ KW[r][2]
    i0 = r3
    i1 = t0 >>> 8
    i2 = t1 >>> 16
    i3 = t2 >>> 24
    i0 &= 255
    i1 &= 255
    i2 &= 255
    i3 &= 255
    r3 = T[i0] ^ T[256 + i1] ^ T[512 + i2] ^ T[768 + i3] ^ KW[r++][3]
    // the final round's table is a simple function of S so we don't use a whole other four tables for it
    es for it        i0 = r0
    i1 = r1 >>> 8
    i2 = r2 >>> 16
    i3 = r3 >>> 24
    i0 = S[i0 & 255] & 255
    i1 = S[i1 & 255] & 255
    i2 = S[i2 & 255] & 255
    i3 = S[i3 & 255] & 255
    C0 = i0 ^ i1 << 8 ^ i2 << 16 ^ i3 << 24 ^ KW[r][0]
    i0 = r1
    i1 = r2 >>> 8
    i2 = r3 >>> 16
    i3 = r0 >>> 24
    i0 = S[i0 & 255] & 255
    i1 = S[i1 & 255] & 255
    i2 = S[i2 & 255] & 255
    i3 = S[i3 & 255] & 255
    C1 = i0 ^ i1 << 8 ^ i2 << 16 ^ i3 << 24 ^ KW[r][1]
    i0 = r2
    i1 = r3 >>> 8
    i2 = r0 >>> 16
    i3 = r1 >>> 24
    i0 = S[i0 & 255] & 255
    i1 = S[i1 & 255] & 255
    i2 = S[i2 & 255] & 255
    i3 = S[i3 & 255] & 255
    C2 = i0 ^ i1 << 8 ^ i2 << 16 ^ i3 << 24 ^ KW[r][2]
    i0 = r3
    i1 = r0 >>> 8
    i2 = r1 >>> 16
    i3 = r2 >>> 24
    i0 = S[i0 & 255] & 255
    i1 = S[i1 & 255] & 255
    i2 = S[i2 & 255] & 255
    i3 = S[i3 & 255] & 255
    C3 = i0 ^ i1 << 8 ^ i2 << 16 ^ i3 << 24 ^ KW[r][3]
    Pack.intToLittleEndian(C0, out, outOff +  0)
    Pack.intToLittleEndian(C1, out, outOff +  4)
    Pack.intToLittleEndian(C2, out, outOff +  8)
    Pack.intToLittleEndian(C3, out, outOff + 12)
    }

    public func decryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64, KW: Array<Array<Int64>>) {
    let C0: Int64 = Pack.littleEndianToInt(in, inOff +  0)
    let C1: Int64 = Pack.littleEndianToInt(in, inOff +  4)
    let C2: Int64 = Pack.littleEndianToInt(in, inOff +  8)
    let C3: Int64 = Pack.littleEndianToInt(in, inOff + 12)
    let t0: Int64 = C0 ^ KW[ROUNDS][0]
    let t1: Int64 = C1 ^ KW[ROUNDS][1]
    let t2: Int64 = C2 ^ KW[ROUNDS][2]
    let r: Int64 = ROUNDS - 1, r0, r1, r2, r3 = C3 ^ KW[ROUNDS][3]
    int i0, i1, i2, i3
    while (r > 1) {
        i0 = t0
        i1 = r3 >>> 8
        i2 = t2 >>> 16
        i3 = t1 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        r0 = Tinv[i0] ^ Tinv[256 + i1] ^ Tinv[512 + i2] ^ Tinv[768 + i3] ^ KW[r][0]
        i0 = t1
        i1 = t0 >>> 8
        i2 = r3 >>> 16
        i3 = t2 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        r1 = Tinv[i0] ^ Tinv[256 + i1] ^ Tinv[512 + i2] ^ Tinv[768 + i3] ^ KW[r][1]
        i0 = t2
        i1 = t1 >>> 8
        i2 = t0 >>> 16
        i3 = r3 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        r2 = Tinv[i0] ^ Tinv[256 + i1] ^ Tinv[512 + i2] ^ Tinv[768 + i3] ^ KW[r][2]
        i0 = r3
        i1 = t2 >>> 8
        i2 = t1 >>> 16
        i3 = t0 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        r3 = Tinv[i0] ^ Tinv[256 + i1] ^ Tinv[512 + i2] ^ Tinv[768 + i3] ^ KW[r--][3]
        i0 = r0
        i1 = r3 >>> 8
        i2 = r2 >>> 16
        i3 = r1 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        t0 = Tinv[i0] ^ Tinv[256 + i1] ^ Tinv[512 + i2] ^ Tinv[768 + i3] ^ KW[r][0]
        i0 = r1
        i1 = r0 >>> 8
        i2 = r3 >>> 16
        i3 = r2 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        t1 = Tinv[i0] ^ Tinv[256 + i1] ^ Tinv[512 + i2] ^ Tinv[768 + i3] ^ KW[r][1]
        i0 = r2
        i1 = r1 >>> 8
        i2 = r0 >>> 16
        i3 = r3 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        t2 = Tinv[i0] ^ Tinv[256 + i1] ^ Tinv[512 + i2] ^ Tinv[768 + i3] ^ KW[r][2]
        i0 = r3
        i1 = r2 >>> 8
        i2 = r1 >>> 16
        i3 = r0 >>> 24
        i0 &= 255
        i1 &= 255
        i2 &= 255
        i3 &= 255
        r3 = Tinv[i0] ^ Tinv[256 + i1] ^ Tinv[512 + i2] ^ Tinv[768 + i3] ^ KW[r--][3]
    }
    i0 = t0
    i1 = r3 >>> 8
    i2 = t2 >>> 16
    i3 = t1 >>> 24
    i0 &= 255
    i1 &= 255
    i2 &= 255
    i3 &= 255
    r0 = Tinv[i0] ^ Tinv[256 + i1] ^ Tinv[512 + i2] ^ Tinv[768 + i3] ^ KW[1][0]
    i0 = t1
    i1 = t0 >>> 8
    i2 = r3 >>> 16
    i3 = t2 >>> 24
    i0 &= 255
    i1 &= 255
    i2 &= 255
    i3 &= 255
    r1 = Tinv[i0] ^ Tinv[256 + i1] ^ Tinv[512 + i2] ^ Tinv[768 + i3] ^ KW[1][1]
    i0 = t2
    i1 = t1 >>> 8
    i2 = t0 >>> 16
    i3 = r3 >>> 24
    i0 &= 255
    i1 &= 255
    i2 &= 255
    i3 &= 255
    r2 = Tinv[i0] ^ Tinv[256 + i1] ^ Tinv[512 + i2] ^ Tinv[768 + i3] ^ KW[1][2]
    i0 = r3
    i1 = t2 >>> 8
    i2 = t1 >>> 16
    i3 = t0 >>> 24
    i0 &= 255
    i1 &= 255
    i2 &= 255
    i3 &= 255
    r3 = Tinv[i0] ^ Tinv[256 + i1] ^ Tinv[512 + i2] ^ Tinv[768 + i3] ^ KW[1][3]
    // the final round's table is a simple function of Si so we don't use a whole other four tables for it
    es for it        i0 = r0
    i1 = r3 >>> 8
    i2 = r2 >>> 16
    i3 = r1 >>> 24
    i0 = Si[i0 & 255] & 255
    i1 = Si[i1 & 255] & 255
    i2 = Si[i2 & 255] & 255
    i3 = Si[i3 & 255] & 255
    C0 = i0 ^ i1 << 8 ^ i2 << 16 ^ i3 << 24 ^ KW[0][0]
    i0 = r1
    i1 = r0 >>> 8
    i2 = r3 >>> 16
    i3 = r2 >>> 24
    i0 = Si[i0 & 255] & 255
    i1 = Si[i1 & 255] & 255
    i2 = Si[i2 & 255] & 255
    i3 = Si[i3 & 255] & 255
    C1 = i0 ^ i1 << 8 ^ i2 << 16 ^ i3 << 24 ^ KW[0][1]
    i0 = r2
    i1 = r1 >>> 8
    i2 = r0 >>> 16
    i3 = r3 >>> 24
    i0 = Si[i0 & 255] & 255
    i1 = Si[i1 & 255] & 255
    i2 = Si[i2 & 255] & 255
    i3 = Si[i3 & 255] & 255
    C2 = i0 ^ i1 << 8 ^ i2 << 16 ^ i3 << 24 ^ KW[0][2]
    i0 = r3
    i1 = r2 >>> 8
    i2 = r1 >>> 16
    i3 = r0 >>> 24
    i0 = Si[i0 & 255] & 255
    i1 = Si[i1 & 255] & 255
    i2 = Si[i2 & 255] & 255
    i3 = Si[i3 & 255] & 255
    C3 = i0 ^ i1 << 8 ^ i2 << 16 ^ i3 << 24 ^ KW[0][3]
    Pack.intToLittleEndian(C0, out, outOff +  0)
    Pack.intToLittleEndian(C1, out, outOff +  4)
    Pack.intToLittleEndian(C2, out, outOff +  8)
    Pack.intToLittleEndian(C3, out, outOff + 12)
    }

    public func bitsOfSecurity(): Int64 {
    if (WorkingKey == null) {
        return 256
    }
    return (WorkingKey.size - 7) << 5
    }

}