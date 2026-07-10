// BLS12_381BasicScheme.cj — 自动翻译
// 源: org.bouncycastle.crypto.bls.BLS12_381BasicScheme
// 模块: bouncycastle::crypto::bls

use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::generators::HKDFBytesGenerator
use bouncycastle::crypto::params::HKDFParameters
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::math

class BLS12_381BasicScheme {

    static public func keyGen(ikm: Array<Int8>, keyInfo: Array<Int8>): BigInt {
    if (ikm == null || ikm.size < 32)        {
            throw new IllegalArgumentException("IKM must be at least 32 bytes") {
    }
    if (keyInfo == null) {
        keyInfo = new byte[0]
    }
    let ikmWithZero: Array<Int8> = Arrays.append(ikm, (byte)0x00)
    let info: Array<Int8> = Arrays.append(keyInfo, (byte)((L >> 8) & 0xff))
    info = Arrays.append(info, (byte)(L & 0xff))
    let salt: Array<Int8> = KEYGEN_SALT_INIT
    let r: BigInt = BLS12_381G1.ORDER
    let okm: Array<Int8> = Array<Int8>(L)
    try        {
            // Loop on the negligible chance that OS2IP(OKM) mod r == 0.
            for (int iteration = 0; iteration < 16; ++iteration)
            {
                salt = sha256(salt);
                HKDFBytesGenerator hkdf = new HKDFBytesGenerator(SHA256Digest.newInstance());
                hkdf.init(new HKDFParameters(ikmWithZero, salt, info));
                hkdf.generateBytes(okm, 0, L);
                BigInteger sk = BigInt(1, okm).mod(r);
                if (sk.sign() != 0)
                {
                    return sk;
                }
            }
            throw new IllegalStateException("KeyGen failed to produce a non-zero secret key");
        }
    finally        {
            okm.fill((byte)0);
            ikmWithZero.fill((byte)0);
        }
    }

    static public func skToPk(sk: BigInt): ECPoint {
    if (sk == null || sk.sign() <= 0 || sk.compareTo(BLS12_381G1.ORDER) >= 0)        {
            throw new IllegalArgumentException("invalid secret key") {
    }
    let curve: ECCurve = BLS12_381G1.createCurve()
    // Constant-time: sk is secret.
    secret.        return BLS12_381G1.constantTimeMultiply(BLS12_381G1.getGenerator(curve), sk)
    }

    static public func keyValidate(pk: ECPoint): Bool {
    if (pk == null || pk.isInfinity()) {
        return false
    }
    if (!pk.isValid()) {
        return false
    }
    return BLS12_381SubgroupCheck.isInG1Subgroup(pk)
    }

    static public func sign(sk: BigInt, message: Array<Int8>): BLS12_381G2Point {
    if (sk == null || sk.sign() <= 0 || sk.compareTo(BLS12_381G1.ORDER) >= 0)        {
            throw new IllegalArgumentException("invalid secret key") {
    }
    let h: BLS12_381G2HashToCurve = BLS12_381G2HashToCurve(DST)
    let q: BLS12_381G2Point = h.hashToCurve(message)
    // Constant-time: sk is secret.
    secret.        return q.constantTimeMultiply(sk)
    }

    static public func verify(pk: ECPoint, message: Array<Int8>, signature: BLS12_381G2Point): Bool {
    if (message == null)        {
            throw new NullPointerException("message must not be null") {
    }
    if (!keyValidate(pk)) {
        return false
    }
    if (signature == null || signature.isInfinity()) {
        return false
    }
    if (!BLS12_381SubgroupCheck.isInG2Subgroup(signature)) {
        return false
    }
    let curve: ECCurve = BLS12_381G1.createCurve()
    let g1: ECPoint = BLS12_381G1.getGenerator(curve)
    let h: BLS12_381G2HashToCurve = BLS12_381G2HashToCurve(DST)
    let q: BLS12_381G2Point = h.hashToCurve(message)
    // Verify e(g1, sig) == e(pk, q) by checking the multi-pairing
    // e(g1, sig) * e(-pk, q) == 1. Combining the two Miller loops and
    // doing one final exponentiation halves the verify time vs. two
    // separate pair() calls.
    i-pairingoops and vs. two) calls.        ECPoint negPk = -pk;        Fp12Element acc = BLS12_381Pairing.multiPair(            new ECPoint[]{g1, negPk}
    ,            new BLS12_381G2Point[]{signature, q}
    );        return Fp12Element.ONE == acc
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
    for (i in 0..messages.size) {
        for (j in 0..messages.size) {
            if (Arrays.areEqual(messages[i], messages[j])) {
                return false
            }
        }
    }
    let h: BLS12_381G2HashToCurve = BLS12_381G2HashToCurve(DST)
    let hashes: Array<BLS12_381G2Point> = Array<BLS12_381G2Point>(pks.size)
    for (i in 0..pks.size) {
        if (!keyValidate(pks[i])) {
            return false
        }
        hashes[i] = h.hashToCurve(messages[i])
    }
    return BLS12_381Aggregation.aggregateVerifyHashed(pks, hashes, sigAgg)
    }

    static public func sha256(in: Array<Int8>): Array<Int8> {
    let d: Digest = SHA256Digest.newInstance()
    d.update(in, 0, in.size)
    let out: Array<Int8> = Array<Int8>(d.getDigestSize())
    d.doFinal(out, 0)
    return out
    }

}