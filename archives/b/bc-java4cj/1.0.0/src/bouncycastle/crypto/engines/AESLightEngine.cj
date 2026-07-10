// AESLightEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.AESLightEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Pack

class AESLightEngine {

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

    static public func mcol(x: Int64): Int64 {
    int t0, t1
    t0  = shift(x, 8)
    t1  = x ^ t0
    return shift(t1, 16) ^ t0 ^ FFmulX(t1)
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
    return (S[x&255]&255 | ((S[(x>>8)&255]&255)<<8) | ((S[(x>>16)&255]&255)<<16) | S[(x>>24)&255]<<24)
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
    let r: Int64 = 1, r0, r1, r2, r3 = C3 ^ KW[0][3]
    while (r < ROUNDS - 1)        {
            r0 = mcol((S[t0&255]&255) ^ ((S[(t1>>8)&255]&255)<<8) ^ ((S[(t2>>16)&255]&255)<<16) ^ (S[(r3>>24)&255]<<24)) ^ KW[r][0];
            r1 = mcol((S[t1&255]&255) ^ ((S[(t2>>8)&255]&255)<<8) ^ ((S[(r3>>16)&255]&255)<<16) ^ (S[(t0>>24)&255]<<24)) ^ KW[r][1];
            r2 = mcol((S[t2&255]&255) ^ ((S[(r3>>8)&255]&255)<<8) ^ ((S[(t0>>16)&255]&255)<<16) ^ (S[(t1>>24)&255]<<24)) ^ KW[r][2];
            r3 = mcol((S[r3&255]&255) ^ ((S[(t0>>8)&255]&255)<<8) ^ ((S[(t1>>16)&255]&255)<<16) ^ (S[(t2>>24)&255]<<24)) ^ KW[r++][3];
            t0 = mcol((S[r0&255]&255) ^ ((S[(r1>>8)&255]&255)<<8) ^ ((S[(r2>>16)&255]&255)<<16) ^ (S[(r3>>24)&255]<<24)) ^ KW[r][0];
            t1 = mcol((S[r1&255]&255) ^ ((S[(r2>>8)&255]&255)<<8) ^ ((S[(r3>>16)&255]&255)<<16) ^ (S[(r0>>24)&255]<<24)) ^ KW[r][1];
            t2 = mcol((S[r2&255]&255) ^ ((S[(r3>>8)&255]&255)<<8) ^ ((S[(r0>>16)&255]&255)<<16) ^ (S[(r1>>24)&255]<<24)) ^ KW[r][2];
            r3 = mcol((S[r3&255]&255) ^ ((S[(r0>>8)&255]&255)<<8) ^ ((S[(r1>>16)&255]&255)<<16) ^ (S[(r2>>24)&255]<<24)) {
        ^ KW[r++][3]
    }
    r0 = mcol((S[t0&255]&255) ^ ((S[(t1>>8)&255]&255)<<8) ^ ((S[(t2>>16)&255]&255)<<16) ^ (S[(r3>>24)&255]<<24)) ^ KW[r][0]
    r1 = mcol((S[t1&255]&255) ^ ((S[(t2>>8)&255]&255)<<8) ^ ((S[(r3>>16)&255]&255)<<16) ^ (S[(t0>>24)&255]<<24)) ^ KW[r][1]
    r2 = mcol((S[t2&255]&255) ^ ((S[(r3>>8)&255]&255)<<8) ^ ((S[(t0>>16)&255]&255)<<16) ^ (S[(t1>>24)&255]<<24)) ^ KW[r][2]
    r3 = mcol((S[r3&255]&255) ^ ((S[(t0>>8)&255]&255)<<8) ^ ((S[(t1>>16)&255]&255)<<16) ^ (S[(t2>>24)&255]<<24)) ^ KW[r++][3]
    // the final round is a simple function of S
    tion of S        C0 = (S[r0&255]&255) ^ ((S[(r1>>8)&255]&255)<<8) ^ ((S[(r2>>16)&255]&255)<<16) ^ (S[(r3>>24)&255]<<24) ^ KW[r][0]
    C1 = (S[r1&255]&255) ^ ((S[(r2>>8)&255]&255)<<8) ^ ((S[(r3>>16)&255]&255)<<16) ^ (S[(r0>>24)&255]<<24) ^ KW[r][1]
    C2 = (S[r2&255]&255) ^ ((S[(r3>>8)&255]&255)<<8) ^ ((S[(r0>>16)&255]&255)<<16) ^ (S[(r1>>24)&255]<<24) ^ KW[r][2]
    C3 = (S[r3&255]&255) ^ ((S[(r0>>8)&255]&255)<<8) ^ ((S[(r1>>16)&255]&255)<<16) ^ (S[(r2>>24)&255]<<24) ^ KW[r][3]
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
    while (r > 1)        {
            r0 = inv_mcol((Si[t0&255]&255) ^ ((Si[(r3>>8)&255]&255)<<8) ^ ((Si[(t2>>16)&255]&255)<<16) ^ (Si[(t1>>24)&255]<<24)) ^ KW[r][0];
            r1 = inv_mcol((Si[t1&255]&255) ^ ((Si[(t0>>8)&255]&255)<<8) ^ ((Si[(r3>>16)&255]&255)<<16) ^ (Si[(t2>>24)&255]<<24)) ^ KW[r][1];
            r2 = inv_mcol((Si[t2&255]&255) ^ ((Si[(t1>>8)&255]&255)<<8) ^ ((Si[(t0>>16)&255]&255)<<16) ^ (Si[(r3>>24)&255]<<24)) ^ KW[r][2];
            r3 = inv_mcol((Si[r3&255]&255) ^ ((Si[(t2>>8)&255]&255)<<8) ^ ((Si[(t1>>16)&255]&255)<<16) ^ (Si[(t0>>24)&255]<<24)) ^ KW[r--][3];
            t0 = inv_mcol((Si[r0&255]&255) ^ ((Si[(r3>>8)&255]&255)<<8) ^ ((Si[(r2>>16)&255]&255)<<16) ^ (Si[(r1>>24)&255]<<24)) ^ KW[r][0];
            t1 = inv_mcol((Si[r1&255]&255) ^ ((Si[(r0>>8)&255]&255)<<8) ^ ((Si[(r3>>16)&255]&255)<<16) ^ (Si[(r2>>24)&255]<<24)) ^ KW[r][1];
            t2 = inv_mcol((Si[r2&255]&255) ^ ((Si[(r1>>8)&255]&255)<<8) ^ ((Si[(r0>>16)&255]&255)<<16) ^ (Si[(r3>>24)&255]<<24)) ^ KW[r][2];
            r3 = inv_mcol((Si[r3&255]&255) ^ ((Si[(r2>>8)&255]&255)<<8) ^ ((Si[(r1>>16)&255]&255)<<16) ^ (Si[(r0>>24)&255]<<24)) {
        ^ KW[r--][3]
    }
    r0 = inv_mcol((Si[t0&255]&255) ^ ((Si[(r3>>8)&255]&255)<<8) ^ ((Si[(t2>>16)&255]&255)<<16) ^ (Si[(t1>>24)&255]<<24)) ^ KW[r][0]
    r1 = inv_mcol((Si[t1&255]&255) ^ ((Si[(t0>>8)&255]&255)<<8) ^ ((Si[(r3>>16)&255]&255)<<16) ^ (Si[(t2>>24)&255]<<24)) ^ KW[r][1]
    r2 = inv_mcol((Si[t2&255]&255) ^ ((Si[(t1>>8)&255]&255)<<8) ^ ((Si[(t0>>16)&255]&255)<<16) ^ (Si[(r3>>24)&255]<<24)) ^ KW[r][2]
    r3 = inv_mcol((Si[r3&255]&255) ^ ((Si[(t2>>8)&255]&255)<<8) ^ ((Si[(t1>>16)&255]&255)<<16) ^ (Si[(t0>>24)&255]<<24)) ^ KW[r][3]
    // the final round's table is a simple function of Si
    ion of Si        C0 = (Si[r0&255]&255) ^ ((Si[(r3>>8)&255]&255)<<8) ^ ((Si[(r2>>16)&255]&255)<<16) ^ (Si[(r1>>24)&255]<<24) ^ KW[0][0]
    C1 = (Si[r1&255]&255) ^ ((Si[(r0>>8)&255]&255)<<8) ^ ((Si[(r3>>16)&255]&255)<<16) ^ (Si[(r2>>24)&255]<<24) ^ KW[0][1]
    C2 = (Si[r2&255]&255) ^ ((Si[(r1>>8)&255]&255)<<8) ^ ((Si[(r0>>16)&255]&255)<<16) ^ (Si[(r3>>24)&255]<<24) ^ KW[0][2]
    C3 = (Si[r3&255]&255) ^ ((Si[(r2>>8)&255]&255)<<8) ^ ((Si[(r1>>16)&255]&255)<<16) ^ (Si[(r0>>24)&255]<<24) ^ KW[0][3]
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