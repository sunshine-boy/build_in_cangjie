// SM4Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.SM4Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Pack

class SM4Engine {

    public func rotateLeft(x: Int64, bits: Int64): Int64 {
    return (x << bits) | (x >>> -bits)
    }

    public func tau(A: Int64): Int64 {
    let b0: Int64 = Sbox[(A >> 24) & 0xff] & 0xff
    let b1: Int64 = Sbox[(A >> 16) & 0xff] & 0xff
    let b2: Int64 = Sbox[(A >> 8) & 0xff] & 0xff
    let b3: Int64 = Sbox[A & 0xff] & 0xff
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    }

    public func L_ap(B: Int64): Int64 {
    return (B ^ (rotateLeft(B, 13)) ^ (rotateLeft(B, 23)))
    }

    public func T_ap(Z: Int64): Int64 {
    return Z |> tau |> L_ap
    }

    public func expandKey(forEncryption: Bool, key: Array<Int8>): Array<Int64> {
    let rk: Array<Int64> = Array<Int64>(32)
    let MK: Array<Int64> = Array<Int64>(4)
    MK[0] = Pack.bigEndianToInt(key, 0)
    MK[1] = Pack.bigEndianToInt(key, 4)
    MK[2] = Pack.bigEndianToInt(key, 8)
    MK[3] = Pack.bigEndianToInt(key, 12)
    var i: Int64
    let K: Array<Int64> = Array<Int64>(4)
    K[0] = MK[0] ^ FK[0]
    K[1] = MK[1] ^ FK[1]
    K[2] = MK[2] ^ FK[2]
    K[3] = MK[3] ^ FK[3]
    if (forEncryption)        {
            rk[0] = K[0] ^ T_ap(K[1] ^ K[2] ^ K[3] ^ CK[0]);
            rk[1] = K[1] ^ T_ap(K[2] ^ K[3] ^ rk[0] ^ CK[1]);
            rk[2] = K[2] ^ T_ap(K[3] ^ rk[0] ^ rk[1] ^ CK[2]);
            rk[3] = K[3] ^ T_ap(rk[0] ^ rk[1] ^ rk[2] ^ CK[3]);
            for (i = 4; i < 32; i++)
            {
                rk[i] = rk[i - 4] ^ T_ap(rk[i - 3] ^ rk[i - 2] ^ rk[i - 1] ^ CK[i]) {
        ;
            }
    }
    else        {
            rk[31] = K[0] ^ T_ap(K[1] ^ K[2] ^ K[3] ^ CK[0]);
            rk[30] = K[1] ^ T_ap(K[2] ^ K[3] ^ rk[31] ^ CK[1]);
            rk[29] = K[2] ^ T_ap(K[3] ^ rk[31] ^ rk[30] ^ CK[2]);
            rk[28] = K[3] ^ T_ap(rk[31] ^ rk[30] ^ rk[29] ^ CK[3]);
            for (i = 27; i >= 0; i--)
            {
                rk[i] = rk[i + 4] ^ T_ap(rk[i + 3] ^ rk[i + 2] ^ rk[i + 1] ^ CK[31 - i]);
            }
        }
    return rk
    }

    public func L(B: Int64): Int64 {
    var C: Int64
    C = (B ^ (rotateLeft(B, 2)) ^ (rotateLeft(B, 10)) ^ (rotateLeft(B,            18)) ^ (rotateLeft(B, 24)))
    return C
    }

    public func T(Z: Int64): Int64 {
    return Z |> tau |> L
    }

    public func F0(X: Array<Int64>, rk: Int64): Int64 {
    return (X[0] ^ T(X[1] ^ X[2] ^ X[3] ^ rk))
    }

    public func F1(X: Array<Int64>, rk: Int64): Int64 {
    return (X[1] ^ T(X[2] ^ X[3] ^ X[0] ^ rk))
    }

    public func F2(X: Array<Int64>, rk: Int64): Int64 {
    return (X[2] ^ T(X[3] ^ X[0] ^ X[1] ^ rk))
    }

    public func F3(X: Array<Int64>, rk: Int64): Int64 {
    return (X[3] ^ T(X[0] ^ X[1] ^ X[2] ^ rk))
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (params instanceof KeyParameter)        {
            byte[] key = ((KeyParameter)params).getKey();

            if (key.size != 16)
            {
                throw new IllegalArgumentException("SM4 requires a 128 bit key");
            }

            rk = expandKey(forEncryption, key) {
    }
    else        {
            throw new IllegalArgumentException("invalid parameter passed to SM4 init - " + params.type.getName());
        }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(            this.getAlgorithmName(), 128, params, Utils.getPurpose(forEncryption)))
    }

    public func getAlgorithmName(): String {
    return "SM4"
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (rk == null)        {
            throw new IllegalStateException("SM4 not initialised") {
    }
    if ((inOff + BLOCK_SIZE) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + BLOCK_SIZE) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    X[0] = Pack.bigEndianToInt(in, inOff)
    X[1] = Pack.bigEndianToInt(in, inOff + 4)
    X[2] = Pack.bigEndianToInt(in, inOff + 8)
    X[3] = Pack.bigEndianToInt(in, inOff + 12)
    var i: Int64
    while (i < 32) {
        X[0] = F0(X, rk[i])
        X[1] = F1(X, rk[i + 1])
        X[2] = F2(X, rk[i + 2])
        X[3] = F3(X, rk[i + 3])
        i += 4
    }
    Pack.intToBigEndian(X[3], out, outOff)
    Pack.intToBigEndian(X[2], out, outOff + 4)
    Pack.intToBigEndian(X[1], out, outOff + 8)
    Pack.intToBigEndian(X[0], out, outOff + 12)
    return BLOCK_SIZE
    }

    public func reset() {
    }

}