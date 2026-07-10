// BLS12_381MessageAugmentation.cj — 自动翻译
// 源: org.bouncycastle.crypto.bls.BLS12_381MessageAugmentation
// 模块: bouncycastle::crypto::bls

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::math

class BLS12_381MessageAugmentation {

    static public func sign(sk: BigInt, message: Array<Int8>): BLS12_381G2Point {
    let pk: ECPoint = BLS12_381BasicScheme.skToPk(sk)
    let augmented: Array<Int8> = augment(pk, message)
    let h: BLS12_381G2HashToCurve = BLS12_381G2HashToCurve(DST)
    // Constant-time: sk is secret.
    secret.        return h.hashToCurve(augmented).constantTimeMultiply(sk)
    }

    static public func verify(pk: ECPoint, message: Array<Int8>, signature: BLS12_381G2Point): Bool {
    if (message == null)        {
            throw new NullPointerException("message must not be null") {
    }
    if (!BLS12_381BasicScheme.keyValidate(pk)) {
        return false
    }
    if (signature == null || signature.isInfinity()            || !BLS12_381SubgroupCheck.isInG2Subgroup(signature)) {
        return false
    }
    let augmented: Array<Int8> = augment(pk, message)
    let h: BLS12_381G2HashToCurve = BLS12_381G2HashToCurve(DST)
    let q: BLS12_381G2Point = h.hashToCurve(augmented)
    let curve: ECCurve = BLS12_381G1.createCurve()
    let g1: ECPoint = BLS12_381G1.getGenerator(curve)
    let acc: Fp12Element = BLS12_381Pairing.multiPair(            new ECPoint[]{g1, -pk}
    ,            new BLS12_381G2Point[]{signature, q}
    )
    return Fp12Element.ONE == acc
    }

    static public func aggregateVerify(pks: Array<ECPoint>, messages: Array<Array<Int8>>, sigAgg: BLS12_381G2Point): Bool {
    if (pks == null || messages == null || pks.size != messages.size || pks.size == 0) {
        return false
    }
    for (i in 0..messages.size) {
        if (pks[i] == null)            {
                throw new NullPointerException("pks[" + i + "] must not be null") {
        }
        if (messages[i] == null)            {
                throw new NullPointerException("messages[" + i + "] must not be null") {
        }
    }
    let h: BLS12_381G2HashToCurve = BLS12_381G2HashToCurve(DST)
    let hashes: Array<BLS12_381G2Point> = Array<BLS12_381G2Point>(pks.size)
    for (i in 0..pks.size) {
        if (!BLS12_381BasicScheme.keyValidate(pks[i])) {
            return false
        }
        hashes[i] = h.hashToCurve(augment(pks[i], messages[i]))
    }
    return BLS12_381Aggregation.aggregateVerifyHashed(pks, hashes, sigAgg)
    }

}