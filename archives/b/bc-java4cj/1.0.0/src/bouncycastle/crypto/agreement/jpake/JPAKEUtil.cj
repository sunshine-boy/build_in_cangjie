// JPAKEUtil.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.jpake.JPAKEUtil
// 模块: bouncycastle::crypto::agreement::jpake

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Mac
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Strings
use std::math
use std::security

class JPAKEUtil {

    static public func generateX1(q: BigInt, random: SecureRandom): BigInt {
    let min: BigInt = ZERO
    let max: BigInt = q - ONE
    return BigIntegers.createRandomInRange(min, max, random)
    }

    static public func generateX2(q: BigInt, random: SecureRandom): BigInt {
    let min: BigInt = ONE
    let max: BigInt = q - ONE
    return BigIntegers.createRandomInRange(min, max, random)
    }

    static public func calculateS(password: Array<Rune>): BigInt {
    return BigInt(1, Strings.toUTF8ByteArray(password))
    }

    static public func calculateGx(p: BigInt, g: BigInt, x: BigInt): BigInt {
    return g.modPow(x, p)
    }

    static public func calculateGA(p: BigInt, gx1: BigInt, gx3: BigInt, gx4: BigInt): BigInt {
    // ga = g^(x1+x3+x4) = g^x1 * g^x3 * g^x4
    // g^x4         return gx1.multiply(gx3).multiply(gx4).mod(p);
    }

    static public func calculateX2s(q: BigInt, x2: BigInt, s: BigInt): BigInt {
    return x2 * s.mod(q)
    }

    static public func calculateA(p: BigInt, q: BigInt, gA: BigInt, x2s: BigInt): BigInt {
    // A = ga^(x*s)
    ga^(x*s)        return gA.modPow(x2s, p)
    }

    static public func calculateZeroKnowledgeProof(p: BigInt, q: BigInt, g: BigInt, gx: BigInt, x: BigInt, participantId: String, digest: Digest, random: SecureRandom): Array<BigInt> {
    let zeroKnowledgeProof: Array<BigInt> = Array<BigInt>(2)
    // Generate a random v, and compute g^v
    ute g^v */        BigInteger vMin = ZERO
    let vMax: BigInt = q - ONE
    let v: BigInt = BigIntegers.createRandomInRange(vMin, vMax, random)
    let gv: BigInt = g.modPow(v, p)
    let h: BigInt = calculateHashForZeroKnowledgeProof(g, gv, gx, participantId, digest)
    // h
    zeroKnowledgeProof[0] = gv
    zeroKnowledgeProof[1] = v - x * h.mod(q)
    // r = v-x*h
    return zeroKnowledgeProof
    }

    static public func calculateHashForZeroKnowledgeProof(g: BigInt, gr: BigInt, gx: BigInt, participantId: String, digest: Digest): BigInt {
    digest.reset()
    updateDigestIncludingSize(digest, g)
    updateDigestIncludingSize(digest, gr)
    updateDigestIncludingSize(digest, gx)
    updateDigestIncludingSize(digest, participantId)
    let output: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(output, 0)
    return BigInt(output)
    }

    static public func validateGx4(gx4: BigInt) {
    if (gx4 == ONE)        {
            throw new CryptoException("g^x validation failed.  g^x should not be 1.") {
    }
    }

    static public func validateGa(ga: BigInt) {
    if (ga == ONE)        {
            throw new CryptoException("ga is equal to 1.  It should not be.  The chances of this happening are on the order of 2^160 for a 160-bit q.  Try again.") {
    }
    }

    static public func validateZeroKnowledgeProof(p: BigInt, q: BigInt, g: BigInt, gx: BigInt, zeroKnowledgeProof: Array<BigInt>, participantId: String, digest: Digest) {
    // sig={g^v,r}
    {g^v,r}
    // BigInteger gv = zeroKnowledgeProof[0];
    let r: BigInt = zeroKnowledgeProof[1]
    let h: BigInt = calculateHashForZeroKnowledgeProof(g, gv, gx, participantId, digest)
    // * Below, I took an straightforward way to compute g^r * g^x^h,
                 * which needs 2 exp. Using a simultaneous computation technique
                 * would only need 1 exp.
    if (!(gx.sign() > 0 && // g^x > 0            gx.compareTo(p) < 0 && // g^x < p            gx.modPow(q, p).equals(ONE) && // g^x^q mod q = 1               */            g.modPow(r, p).multiply(gx.modPow(h, p)).mod(p).equals(gv))) // g^v=g^r * g^x^h        {
            throw new CryptoException("Zero-knowledge proof validation failed") {
    }
    }

    static public func calculateKeyingMaterial(p: BigInt, q: BigInt, gx4: BigInt, x2: BigInt, s: BigInt, B: BigInt): BigInt {
    return gx4.modPow(x2 * -s.mod(q), p).multiply(B).modPow(x2, p)
    }

    static public func validateParticipantIdsDiffer(participantId1: String, participantId2: String) {
    if (participantId1 == participantId2)        {
            throw new CryptoException(
                "Both participants are using the same participantId ("
                    + participantId1
                    + "). This is not allowed. "
                    + "Each participant must use a unique participantId.") {
    }
    }

    static public func validateParticipantIdsEqual(expectedParticipantId: String, actualParticipantId: String) {
    if (!expectedParticipantId == actualParticipantId)        {
            throw new CryptoException(
                "Received payload from incorrect partner ("
                    + actualParticipantId
                    + "). Expected to receive payload from "
                    + expectedParticipantId
                    + ".") {
    }
    }

    static public func validateNotNull(object: Any, description: String) {
    if (object == null)        {
            throw new NullPointerException(description + " must not be null") {
    }
    }

    static public func calculateMacTag(participantId: String, partnerParticipantId: String, gx1: BigInt, gx2: BigInt, gx3: BigInt, gx4: BigInt, keyingMaterial: BigInt, digest: Digest): BigInt {
    let macKey: Array<Int8> = calculateMacKey(            keyingMaterial,            digest)
    let mac: HMac = HMac(digest)
    let macOutput: Array<Int8> = Array<Int8>(mac.getMacSize())
    mac.init(new KeyParameter(macKey))
    // * MacData = "KC_1_U" || participantId_Alice || participantId_Bob || gx1 || gx2 || gx3 || gx4.
    | gx4.         */        updateMac(mac, "KC_1_U")
    updateMac(mac, participantId)
    updateMac(mac, partnerParticipantId)
    updateMac(mac, gx1)
    updateMac(mac, gx2)
    updateMac(mac, gx3)
    updateMac(mac, gx4)
    mac.doFinal(macOutput, 0)
    macKey.fill((byte)0)
    return BigInt(macOutput)
    }

    static public func calculateMacKey(keyingMaterial: BigInt, digest: Digest): Array<Int8> {
    digest.reset()
    updateDigest(digest, keyingMaterial)
    // * This constant is used to ensure that the macKey is NOT the same as the derived key.
    // updateDigest(digest, "JPAKE_KC");
    let output: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(output, 0)
    return output
    }

    static public func validateMacTag(participantId: String, partnerParticipantId: String, gx1: BigInt, gx2: BigInt, gx3: BigInt, gx4: BigInt, keyingMaterial: BigInt, digest: Digest, partnerMacTag: BigInt) {
    // * Calculate the expected MacTag using the parameters as the partner
         * would have used when the partner called calculateMacTag.
         * 
         * i.e. basically all the parameters are reversed.
         * participantId <-> partnerParticipantId
         *            x1 <-> x3
         *            x2 <-> x4
    // BigInteger expectedMacTag = calculateMacTag(            partnerParticipantId,            participantId,            gx3,            gx4,            gx1,            gx2,            keyingMaterial,            digest);
    if (!expectedMacTag == partnerMacTag)        {
            throw new CryptoException(
                "Partner MacTag validation failed. "
                    + "Therefore, the password, MAC, or digest algorithm of each participant does not match.") {
    }
    }

    static public func updateDigest(digest: Digest, bigInteger: BigInt) {
    let byteArray: Array<Int8> = BigIntegers.asUnsignedByteArray(bigInteger)
    digest.update(byteArray, 0, byteArray.size)
    byteArray.fill((byte)0)
    }

    static public func updateDigestIncludingSize(digest: Digest, bigInteger: BigInt) {
    let byteArray: Array<Int8> = BigIntegers.asUnsignedByteArray(bigInteger)
    digest.update(intToByteArray(byteArray.size), 0, 4)
    digest.update(byteArray, 0, byteArray.size)
    byteArray.fill((byte)0)
    }

    static public func updateMac(mac: Mac, bigInteger: BigInt) {
    let byteArray: Array<Int8> = BigIntegers.asUnsignedByteArray(bigInteger)
    mac.update(byteArray, 0, byteArray.size)
    byteArray.fill((byte)0)
    }

    static public func intToByteArray(value: Int64): Array<Int8> {
    return new byte[]{
            (byte)(value >>> 24),
            (byte)(value >>> 16),
            (byte)(value >>> 8),
            (byte)value
        }
    }

}