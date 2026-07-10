// SerpentEngineBase.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.SerpentEngineBase
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter

class SerpentEngineBase {

    public func init(encrypting: Bool, params: CipherParameters) {
    if (params instanceof KeyParameter)        {
            this.encrypting = encrypting;
            byte[] keyBytes = ((KeyParameter)params).getKey();
            this.wKey = makeWorkingKey(keyBytes);

            CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), keyBytes.size * 8, params, getPurpose())) {
        ;
            return
    }
    throw new IllegalArgumentException("invalid parameter passed to " + getAlgorithmName() + " init - " + params.type.getName())
    }

    public func getAlgorithmName(): String {
    return "Serpent"
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (wKey == null)        {
            throw new IllegalStateException(getAlgorithmName() + " not initialised") {
    }
    if ((inOff + BLOCK_SIZE) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + BLOCK_SIZE) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    if (encrypting)        {
            encryptBlock(in, inOff, out, outOff) {
    }
    else        {
            decryptBlock(in, inOff, out, outOff);
        }
    return BLOCK_SIZE
    }

    public func reset() {
    }

    static public func rotateLeft(x: Int64, bits: Int64): Int64 {
    return (x << bits) | (x >>> -bits)
    }

    static public func rotateRight(x: Int64, bits: Int64): Int64 {
    return (x >>> bits) | (x << -bits)
    }

    public func sb0(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t1: Int64 = a ^ d
    let t3: Int64 = c ^ t1
    let t4: Int64 = b ^ t3
    X[3] = (a & d) ^ t4
    let t7: Int64 = a ^ (b & t1)
    X[2] = t4 ^ (c | t7)
    let t12: Int64 = X[3] & (t3 ^ t7)
    X[1] = (~t3) ^ t12
    X[0] = t12 ^ (~t7)
    }

    public func ib0(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t1: Int64 = ~a
    let t2: Int64 = a ^ b
    let t4: Int64 = d ^ (t1 | t2)
    let t5: Int64 = c ^ t4
    X[2] = t2 ^ t5
    let t8: Int64 = t1 ^ (d & t2)
    X[1] = t4 ^ (X[2] & t8)
    X[3] = (a & t4) ^ (t5 | X[1])
    X[0] = X[3] ^ (t5 ^ t8)
    }

    public func sb1(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t2: Int64 = b ^ (~a)
    let t5: Int64 = c ^ (a | t2)
    X[2] = d ^ t5
    let t7: Int64 = b ^ (d | t2)
    let t8: Int64 = t2 ^ X[2]
    X[3] = t8 ^ (t5 & t7)
    let t11: Int64 = t5 ^ t7
    X[1] = X[3] ^ t11
    X[0] = t5 ^ (t8 & t11)
    }

    public func ib1(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t1: Int64 = b ^ d
    let t3: Int64 = a ^ (b & t1)
    let t4: Int64 = t1 ^ t3
    X[3] = c ^ t4
    let t7: Int64 = b ^ (t1 & t3)
    let t8: Int64 = X[3] | t7
    X[1] = t3 ^ t8
    let t10: Int64 = ~X[1]
    let t11: Int64 = X[3] ^ t7
    X[0] = t10 ^ t11
    X[2] = t4 ^ (t10 | t11)
    }

    public func sb2(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t1: Int64 = ~a
    let t2: Int64 = b ^ d
    let t3: Int64 = c & t1
    X[0] = t2 ^ t3
    let t5: Int64 = c ^ t1
    let t6: Int64 = c ^ X[0]
    let t7: Int64 = b & t6
    X[3] = t5 ^ t7
    X[2] = a ^ ((d | t7) & (X[0] | t5))
    X[1] = (t2 ^ X[3]) ^ (X[2] ^ (d | t1))
    }

    public func ib2(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t1: Int64 = b ^ d
    let t2: Int64 = ~t1
    let t3: Int64 = a ^ c
    let t4: Int64 = c ^ t1
    let t5: Int64 = b & t4
    X[0] = t3 ^ t5
    let t7: Int64 = a | t2
    let t8: Int64 = d ^ t7
    let t9: Int64 = t3 | t8
    X[3] = t1 ^ t9
    let t11: Int64 = ~t4
    let t12: Int64 = X[0] | X[3]
    X[1] = t11 ^ t12
    X[2] = (d & t11) ^ (t3 ^ t12)
    }

    public func sb3(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t1: Int64 = a ^ b
    let t2: Int64 = a & c
    let t3: Int64 = a | d
    let t4: Int64 = c ^ d
    let t5: Int64 = t1 & t3
    let t6: Int64 = t2 | t5
    X[2] = t4 ^ t6
    let t8: Int64 = b ^ t3
    let t9: Int64 = t6 ^ t8
    let t10: Int64 = t4 & t9
    X[0] = t1 ^ t10
    let t12: Int64 = X[2] & X[0]
    X[1] = t9 ^ t12
    X[3] = (b | d) ^ (t4 ^ t12)
    }

    public func ib3(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t1: Int64 = a | b
    let t2: Int64 = b ^ c
    let t3: Int64 = b & t2
    let t4: Int64 = a ^ t3
    let t5: Int64 = c ^ t4
    let t6: Int64 = d | t4
    X[0] = t2 ^ t6
    let t8: Int64 = t2 | t6
    let t9: Int64 = d ^ t8
    X[2] = t5 ^ t9
    let t11: Int64 = t1 ^ t9
    let t12: Int64 = X[0] & t11
    X[3] = t4 ^ t12
    X[1] = X[3] ^ (X[0] ^ t11)
    }

    public func sb4(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t1: Int64 = a ^ d
    let t2: Int64 = d & t1
    let t3: Int64 = c ^ t2
    let t4: Int64 = b | t3
    X[3] = t1 ^ t4
    let t6: Int64 = ~b
    let t7: Int64 = t1 | t6
    X[0] = t3 ^ t7
    let t9: Int64 = a & X[0]
    let t10: Int64 = t1 ^ t6
    let t11: Int64 = t4 & t10
    X[2] = t9 ^ t11
    X[1] = (a ^ t3) ^ (t10 & X[2])
    }

    public func ib4(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t1: Int64 = c | d
    let t2: Int64 = a & t1
    let t3: Int64 = b ^ t2
    let t4: Int64 = a & t3
    let t5: Int64 = c ^ t4
    X[1] = d ^ t5
    let t7: Int64 = ~a
    let t8: Int64 = t5 & X[1]
    X[3] = t3 ^ t8
    let t10: Int64 = X[1] | t7
    let t11: Int64 = d ^ t10
    X[0] = X[3] ^ t11
    X[2] = (t3 & t11) ^ (X[1] ^ t7)
    }

    public func sb5(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t1: Int64 = ~a
    let t2: Int64 = a ^ b
    let t3: Int64 = a ^ d
    let t4: Int64 = c ^ t1
    let t5: Int64 = t2 | t3
    X[0] = t4 ^ t5
    let t7: Int64 = d & X[0]
    let t8: Int64 = t2 ^ X[0]
    X[1] = t7 ^ t8
    let t10: Int64 = t1 | X[0]
    let t11: Int64 = t2 | t7
    let t12: Int64 = t3 ^ t10
    X[2] = t11 ^ t12
    X[3] = (b ^ t7) ^ (X[1] & t12)
    }

    public func ib5(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t1: Int64 = ~c
    let t2: Int64 = b & t1
    let t3: Int64 = d ^ t2
    let t4: Int64 = a & t3
    let t5: Int64 = b ^ t1
    X[3] = t4 ^ t5
    let t7: Int64 = b | X[3]
    let t8: Int64 = a & t7
    X[1] = t3 ^ t8
    let t10: Int64 = a | d
    let t11: Int64 = t1 ^ t7
    X[0] = t10 ^ t11
    X[2] = (b & t10) ^ (t4 | (a ^ c))
    }

    public func sb6(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t1: Int64 = ~a
    let t2: Int64 = a ^ d
    let t3: Int64 = b ^ t2
    let t4: Int64 = t1 | t2
    let t5: Int64 = c ^ t4
    X[1] = b ^ t5
    let t7: Int64 = t2 | X[1]
    let t8: Int64 = d ^ t7
    let t9: Int64 = t5 & t8
    X[2] = t3 ^ t9
    let t11: Int64 = t5 ^ t8
    X[0] = X[2] ^ t11
    X[3] = (~t5) ^ (t3 & t11)
    }

    public func ib6(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t1: Int64 = ~a
    let t2: Int64 = a ^ b
    let t3: Int64 = c ^ t2
    let t4: Int64 = c | t1
    let t5: Int64 = d ^ t4
    X[1] = t3 ^ t5
    let t7: Int64 = t3 & t5
    let t8: Int64 = t2 ^ t7
    let t9: Int64 = b | t8
    X[3] = t5 ^ t9
    let t11: Int64 = b | X[3]
    X[0] = t8 ^ t11
    X[2] = (d & t1) ^ (t3 ^ t11)
    }

    public func sb7(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t1: Int64 = b ^ c
    let t2: Int64 = c & t1
    let t3: Int64 = d ^ t2
    let t4: Int64 = a ^ t3
    let t5: Int64 = d | t1
    let t6: Int64 = t4 & t5
    X[1] = b ^ t6
    let t8: Int64 = t3 | X[1]
    let t9: Int64 = a & t4
    X[3] = t1 ^ t9
    let t11: Int64 = t4 ^ t8
    let t12: Int64 = X[3] & t11
    X[2] = t3 ^ t12
    X[0] = (~t11) ^ (X[3] & X[2])
    }

    public func ib7(X: Array<Int64>, a: Int64, b: Int64, c: Int64, d: Int64) {
    let t3: Int64 = c | (a & b)
    let t4: Int64 = d & (a | b)
    X[3] = t3 ^ t4
    let t6: Int64 = ~d
    let t7: Int64 = b ^ t4
    let t9: Int64 = t7 | (X[3] ^ t6)
    X[1] = a ^ t9
    X[0] = (c ^ t7) ^ (d | X[1])
    X[2] = (t3 ^ X[1]) ^ (X[0] ^ (a & X[3]))
    }

    public func LT(X: Array<Int64>) {
    let x0: Int64 = rotateLeft(X[0], 13)
    let x2: Int64 = rotateLeft(X[2], 3)
    let x1: Int64 = X[1] ^ x0 ^ x2
    let x3: Int64 = X[3] ^ x2 ^ x0 << 3
    X[1]  = rotateLeft(x1, 1)
    X[3]  = rotateLeft(x3, 7)
    X[0]  = rotateLeft(x0 ^ X[1] ^ X[3], 5)
    X[2]  = rotateLeft(x2 ^ X[3] ^ (X[1] << 7), 22)
    }

    public func inverseLT(X: Array<Int64>) {
    let x2: Int64 = rotateRight(X[2], 22) ^ X[3] ^ (X[1] << 7)
    let x0: Int64 = rotateRight(X[0], 5) ^ X[1] ^ X[3]
    let x3: Int64 = rotateRight(X[3], 7)
    let x1: Int64 = rotateRight(X[1], 1)
    X[3] = x3 ^ x2 ^ x0 << 3
    X[1] = x1 ^ x0 ^ x2
    X[2] = rotateRight(x2, 3)
    X[0] = rotateRight(x0, 13)
    }

    public func getPurpose(): CryptoServicePurpose {
    if (wKey == null) {
        return CryptoServicePurpose.ANY
    }
    return (if(encrypting) { CryptoServicePurpose.ENCRYPTION } else { CryptoServicePurpose.DECRYPTION })
    }

}