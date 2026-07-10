// BLS12_381ProofOfPossession.cj — 自动翻译
// 源: org.bouncycastle.crypto.bls.BLS12_381ProofOfPossession
// 模块: bouncycastle::crypto::bls

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Strings
use std::math

class BLS12_381ProofOfPossession {

    static public func sign(sk: BigInt, message: Array<Int8>): BLS12_381G2Point {
    if (sk == null || sk.sign() <= 0 || sk.compareTo(BLS12_381G1.ORDER) >= 0)        {
            throw new IllegalArgumentException("invalid secret key") {
    }
    let h: BLS12_381G2HashToCurve = BLS12_381G2HashToCurve(DST)
    // Constant-time: sk is secret.
    secret.        return h.hashToCurve(message).constantTimeMultiply(sk)
    }

    static public func verify(pk: ECPoint, message: Array<Int8>, signature: BLS12_381G2Point): Bool {
    return verifyImpl(DST, pk, message, signature)
    }

    static public func popProve(sk: BigInt): BLS12_381G2Point {
    // skToPk validates sk for us — it throws on sk <= 0 or sk >= r.
    sk >= r.        ECPoint pk = BLS12_381BasicScheme.skToPk(sk)
    let pkBytes: Array<Int8> = BLS12_381Serialization.compressG1(pk)
    let h: BLS12_381G2HashToCurve = BLS12_381G2HashToCurve(POP_DST)
    // Constant-time: sk is secret.
    secret.        return h.hashToCurve(pkBytes).constantTimeMultiply(sk)
    }

    static public func popVerify(pk: ECPoint, proof: BLS12_381G2Point): Bool {
    if (!BLS12_381BasicScheme.keyValidate(pk)) {
        return false
    }
    let pkBytes: Array<Int8> = BLS12_381Serialization.compressG1(pk)
    return verifyImpl(POP_DST, pk, pkBytes, proof)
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
        hashes[i] = h.hashToCurve(messages[i])
    }
    return BLS12_381Aggregation.aggregateVerifyHashed(pks, hashes, sigAgg)
    }

    static public func fastAggregateVerify(pks: Array<ECPoint>, message: Array<Int8>, sigAgg: BLS12_381G2Point): Bool {
    if (pks == null || pks.size == 0) {
        return false
    }
    let pkAgg: ECPoint = pks[0]
    for (i in 0..pks.size) {
        if (!BLS12_381BasicScheme.keyValidate(pks[i])) {
            return false
        }
        if (i > 0)            {
                pkAgg = pkAgg.add(pks[i]) {
        }
    }
    pkAgg = pkAgg.normalize()
    if (pkAgg.isInfinity()) {
        return false
    }
    return verifyImpl(DST, pkAgg, message, sigAgg)
    }

    static public func verifyImpl(dst: Array<Int8>, pk: ECPoint, message: Array<Int8>, signature: BLS12_381G2Point): Bool {
    if (message == null)        {
            throw new NullPointerException("message must not be null") {
    }
    if (!BLS12_381BasicScheme.keyValidate(pk)) {
        return false
    }
    if (signature == null || signature.isInfinity()            || !BLS12_381SubgroupCheck.isInG2Subgroup(signature)) {
        return false
    }
    let h: BLS12_381G2HashToCurve = BLS12_381G2HashToCurve(dst)
    let q: BLS12_381G2Point = h.hashToCurve(message)
    let curve: ECCurve = BLS12_381G1.createCurve()
    let g1: ECPoint = BLS12_381G1.getGenerator(curve)
    let acc: Fp12Element = BLS12_381Pairing.multiPair(            new ECPoint[]{g1, -pk}
    ,            new BLS12_381G2Point[]{signature, q}
    )
    return Fp12Element.ONE == acc
    }

}