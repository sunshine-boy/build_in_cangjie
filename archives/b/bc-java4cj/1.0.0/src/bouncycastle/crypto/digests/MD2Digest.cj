// MD2Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.MD2Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::util::Memoable

class MD2Digest {

    public func copyIn(t: MD2Digest) {
    Array::copyOf(t.X,  t.X.size)
    xOff = t.xOff
    Array::copyOf(t.M,  t.M.size)
    mOff = t.mOff
    Array::copyOf(t.C,  t.C.size)
    COff = t.COff
    }

    public func getAlgorithmName(): String {
    return "MD2"
    }

    public func getDigestSize(): Int64 {
    return DIGEST_LENGTH
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    // add padding
    padding        byte paddingByte = (byte)(M.size-mOff)
    for (i in 0..M.size) {
        M[i] = paddingByte
    }
    //do final check sum
    heck sum        processCheckSum(M)
    // do final block process
    process        processBlock(M)
    processBlock(C)
    Array::copyOf(X, 16)
    reset()
    return DIGEST_LENGTH
    }

    public func reset() {
    xOff = 0
    var i = 0
    while (i != X.size) {
        X[i] = 0
        i++
    }
    mOff = 0
    var i = 0
    while (i != M.size) {
        M[i] = 0
        i++
    }
    COff = 0
    var i = 0
    while (i != C.size) {
        C[i] = 0
        i++
    }
    }

    public func update(in: Int8) {
    M[mOff++] = in
    if (mOff == 16)        {
            processCheckSum(M);
            processBlock(M) {
        ;
            mOff = 0
    }
    }

    public func processCheckSum(m: Array<Int8>) {
    let L: Int64 = C[15]
    for (i in 0..16) {
        C[i] ^= S[(m[i] ^ L) & 0xff]
        L = C[i]
    }
    }

    public func processBlock(m: Array<Int8>) {
    for (i in 0..16) {
        X[i+16] = m[i]
        X[i+32] = (byte)(m[i] ^ X[i])
    }
    // encrypt block
    pt block        int t = 0
    for (j in 0..18) {
        for (k in 0..48) {
            t = X[k] ^= S[t]
            t = t & 0xff
        }
        t = (t + j)%256
    }
    }

    public func getByteLength(): Int64 {
    return 16
    }

    public func copy(): Memoable {
    return MD2Digest(this)
    }

}