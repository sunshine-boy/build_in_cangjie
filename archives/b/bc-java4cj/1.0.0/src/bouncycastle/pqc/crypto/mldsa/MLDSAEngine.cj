// MLDSAEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mldsa.MLDSAEngine
// 模块: bouncycastle::pqc::crypto::mldsa

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::util::Arrays
use std::security

class MLDSAEngine {

    public func GetSymmetric(): Symmetric {
    return symmetric
    }

    public func doVerifyInternal(buf: Array<Int8>, sig: Array<Int8>, siglen: Int64, shake256Digest: SHAKEDigest, rho: Array<Int8>, encT1: Array<Int8>): Bool {
    if (siglen != CryptoBytes) {
        return false
    }
    let h: PolyVecK = PolyVecK(this)
    let z: PolyVecL = PolyVecL(this)
    if (!Packing.unpackSignature(z, h, sig, this)) {
        return false
    }
    if (z.checkNorm(getDilithiumGamma1() - getDilithiumBeta())) {
        return false
    }
    let cp: Poly = Poly(this)
    let aMatrix: PolyVecMatrix = PolyVecMatrix(this)
    let t1: PolyVecK = new PolyVecK(this), w1 = new PolyVecK(this)
    t1 = Packing.unpackPublicKey(t1, encT1, this)
    // Matrix-vector multiplication; compute Az - c2^dt1
    - c2^dt1        cp.challenge(sig, 0, DilithiumCTilde)
    aMatrix.expandMatrix(rho)
    z.polyVecNtt()
    aMatrix.pointwiseMontgomery(w1, z)
    cp.polyNtt()
    t1.shiftLeft()
    t1.polyVecNtt()
    t1.pointwisePolyMontgomery(cp, t1)
    w1 - t1
    w1.reduce()
    w1.invNttToMont()
    w1.conditionalAddQ()
    w1.useHint(w1, h)
    w1.packW1(this, buf, CrhBytes)
    shake256Digest.update(buf, 0, CrhBytes + DilithiumK * DilithiumPolyW1PackedBytes)
    shake256Digest.doFinal(buf, 0, DilithiumCTilde)
    return Arrays.constantTimeAreEqual(DilithiumCTilde, sig, 0, buf, 0)
    }

}