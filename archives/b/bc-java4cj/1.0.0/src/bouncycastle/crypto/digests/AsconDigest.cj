// AsconDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.AsconDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::OutputLengthException
use std::io

class AsconDigest {

    public func ROR(x: Int64, n: Int64): Int64 {
    return x >>> n | x << (64 - n)
    }

    public func ROUND(C: Int64) {
    let t0: Int64 = x0 ^ x1 ^ x2 ^ x3 ^ C ^ (x1 & (x0 ^ x2 ^ x4 ^ C))
    let t1: Int64 = x0 ^ x2 ^ x3 ^ x4 ^ C ^ ((x1 ^ x2 ^ C) & (x1 ^ x3))
    let t2: Int64 = x1 ^ x2 ^ x4 ^ C ^ (x3 & x4)
    let t3: Int64 = x0 ^ x1 ^ x2 ^ C ^ ((~x0) & (x3 ^ x4))
    let t4: Int64 = x1 ^ x3 ^ x4 ^ ((x0 ^ x4) & x1)
    x0 = t0 ^ ROR(t0, 19) ^ ROR(t0, 28)
    x1 = t1 ^ ROR(t1, 39) ^ ROR(t1, 61)
    x2 = ~(t2 ^ ROR(t2, 1) ^ ROR(t2, 6))
    x3 = t3 ^ ROR(t3, 10) ^ ROR(t3, 17)
    x4 = t4 ^ ROR(t4, 7) ^ ROR(t4, 41)
    }

    public func P(nr: Int64) {
    if (nr == 12)        {
            ROUND(0xf0L);
            ROUND(0xe1L);
            ROUND(0xd2L);
            ROUND(0xc3L) {
    }
    if (nr >= 8)        {
            ROUND(0xb4L);
            ROUND(0xa5L) {
    }
    ROUND(0x96L)
    ROUND(0x87L)
    ROUND(0x78L)
    ROUND(0x69L)
    ROUND(0x5aL)
    ROUND(0x4bL)
    }

    public func PAD(i: Int64): Int64 {
    return 0x80L << (56 - (i << 3))
    }

    public func LOADBYTES(bytes: Array<final byte>, inOff: Int64, n: Int64): Int64 {
    let x: Int64 = 0
    for (i in 0..n) {
        x |= (bytes[i + inOff] & 0xFFL) << ((7 - i) << 3)
    }
    return x
    }

    public func STOREBYTES(bytes: Array<Int8>, inOff: Int64, w: Int64, n: Int64) {
    for (i in 0..n) {
        bytes[i + inOff] = (byte)(w >>> ((7 - i) << 3))
    }
    }

    public func getAlgorithmName(): String {
    return algorithmName
    }

    public func getDigestSize(): Int64 {
    return CRYPTO_BYTES
    }

    public func getByteLength(): Int64 {
    return ASCON_HASH_RATE
    }

    public func update(in: Int8) {
    buffer.write(in)
    }

    public func doFinal(output: Array<Int8>, outOff: Int64): Int64 {
    if (CRYPTO_BYTES + outOff > output.size)        {
            throw new OutputLengthException("output buffer is too short") {
    }
    let input: Array<Int8> = buffer.toByteArray()
    let len: Int64 = buffer.size
    let inOff: Int64 = 0
    // absorb full plaintext blocks
    blocks */        int ASCON_HASH_RATE = 8
    while (len >= ASCON_HASH_RATE)        {
            x0 ^= LOADBYTES(input, inOff, 8);
            P(ASCON_PB_ROUNDS) {
        inOff += ASCON_HASH_RATE
        len -= ASCON_HASH_RATE
    }
    // absorb final plaintext block
    block */        x0 ^= LOADBYTES(input, inOff, len)
    x0 ^= PAD(len)
    let ASCON_PA_ROUNDS: Int64 = 12
    P(ASCON_PA_ROUNDS)
    // squeeze full output blocks
    blocks */        len = CRYPTO_BYTES
    while (len > ASCON_HASH_RATE)        {
            STOREBYTES(output, outOff, x0, 8);
            P(ASCON_PB_ROUNDS) {
        outOff += ASCON_HASH_RATE
        len -= ASCON_HASH_RATE
    }
    // squeeze final output block
    block */        STOREBYTES(output, outOff, x0, len)
    reset()
    return CRYPTO_BYTES
    }

    public func reset() {
    buffer.reset()
    // initialize
    ialize */        switch (asconParameters.ord)        {
        case 1: //AsconHashA:
            x0 = 92044056785660070L;
            x1 = 8326807761760157607L;
            x2 = 3371194088139667532L;
            x3 = -2956994353054992515L;
            x4 = -6828509670848688761L;
            break;
        case 0: //AsconHash:
            x0 = -1255492011513352131L;
            x1 = -8380609354527731710L;
            x2 = -5437372128236807582L;
            x3 = 4834782570098516968L;
            x4 = 3787428097924915520L;
            break;
        }
    }

}