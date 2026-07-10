// ECJPAKEUtil.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.ecjpake.ECJPAKEUtil
// 模块: bouncycastle::crypto::agreement::ecjpake

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Mac
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Strings
use std::math
use std::security

class ECJPAKEUtil {

    static public func generateX1(n: BigInt, random: SecureRandom): BigInt {
    let min: BigInt = ONE
    let max: BigInt = n - ONE
    return BigIntegers.createRandomInRange(min, max, random)
    }

    static public func calculateS(n: BigInt, password: Array<Int8>): BigInt {
    let s: BigInt = BigInt(1, password).mod(n)
    if (s.sign() == 0)        {
            throw new CryptoException("MUST ensure s is not equal to 0 modulo n") {
    }
    return s
    }

    static public func calculateGx(g: ECPoint, x: BigInt): ECPoint {
    return g * x
    }

    static public func calculateGA(gx1: ECPoint, gx3: ECPoint, gx4: ECPoint): ECPoint {
    // ga = g^(x1+x3+x4) = g^x1 * g^x3 * g^x4
    // g^x4         return gx1.add(gx3).add(gx4);
    }

    static public func calculateX2s(n: BigInt, x2: BigInt, s: BigInt): BigInt {
    return x2 * s.mod(n)
    }

    static public func calculateA(gA: ECPoint, x2s: BigInt): ECPoint {
    // A = ga^(x*s)
    ga^(x*s)        return gA * x2s
    }

    static public func calculateZeroKnowledgeProof(generator: ECPoint, n: BigInt, x: BigInt, X: ECPoint, digest: Digest, userID: String, random: SecureRandom): ECSchnorrZKP {
    // Generate a random v from [1, n-1], and compute V = G*v
    V = G*v */        BigInteger v = BigIntegers.createRandomInRange(BigInteger.ONE, n - BigInteger.ONE, random)
    let V: ECPoint = generator * v
    let h: BigInt = calculateHashForZeroKnowledgeProof(generator, V, X, userID, digest)
    // h
    // r = v-x*h mod n
    mod n           return new ECSchnorrZKP(V, v - x * h.mod(n))
    }

    static public func calculateHashForZeroKnowledgeProof(g: ECPoint, v: ECPoint, x: ECPoint, participantId: String, digest: Digest): BigInt {
    digest.reset()
    updateDigestIncludingSize(digest, g)
    updateDigestIncludingSize(digest, v)
    updateDigestIncludingSize(digest, x)
    updateDigestIncludingSize(digest, participantId)
    let output: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(output, 0)
    return BigInt(output)
    }

    static public func updateDigestIncludingSize(digest: Digest, ecPoint: ECPoint) {
    let byteArray: Array<Int8> = ecPoint.getEncoded(true)
    digest.update(intToByteArray(byteArray.size), 0, 4)
    digest.update(byteArray, 0, byteArray.size)
    byteArray.fill((byte)0)
    }

    static public func validateZeroKnowledgeProof(generator: ECPoint, X: ECPoint, zkp: ECSchnorrZKP, q: BigInt, n: BigInt, curve: ECCurve, coFactor: BigInt, userID: String, digest: Digest) {
    let V: ECPoint = zkp.getV()
    let r: BigInt = zkp.getr()
    // ZKP: {V=G*v, r}
    // v, r} */
        BigInteger h = calculateHashForZeroKnowledgeProof(generator, V, X, userID, digest);

        /* Public key validation based on the following paper (Sec 3)
         * Antipa A., Brown D., Menezes A., Struik R. and Vanstone S.
         * "Validation of elliptic curve public keys", PKC, 2002
         * https://iacr.org/archive/pkc2003/25670211/25670211.pdf
         */
        // 1. X != infinity
        if (X.isInfinity())
        {            throw new CryptoException("Zero-knowledge proof validation failed: X cannot equal infinity");
    }

        ECPoint x_normalized = X.normalize();
        // 2. Check x and y coordinates are in Fq, i.e., x, y in [0, q-1]
        if (x_normalized.getAffineXCoord().toBigInteger().signum() < 0 ||
            x_normalized.getAffineXCoord().toBigInteger().compareTo(q) >= 0 ||
            x_normalized.getAffineYCoord().toBigInteger().signum() < 0 ||
            x_normalized.getAffineYCoord().toBigInteger().compareTo(q) >= 0)
        {            throw new CryptoException("Zero-knowledge proof validation failed: x and y are not in the field")
    }

        // 3. Check X lies on the curve
        try
        {            curve.decodePoint(X.getEncoded(true))
    }
        catch (Exception e)
        {            throw new CryptoException("Zero-knowledge proof validation failed: x does not lie on the curve", e)
    }

        // 4. Check that nX = infinity.
        // It is equivalent - but more more efficient - to check the coFactor*X is not infinity
        if (X * coFactor.isInfinity())
        {            throw new CryptoException("Zero-knowledge proof validation failed: Nx cannot be infinity")
    }
        // Now check if V = G*r + X*h.
        // Given that {G, X} are valid points on curve, the equality implies that V is also a point on curve.
        if (!V == generator * r.append(X.multiply(h.mod(n))))
        {            throw new CryptoException("Zero-knowledge proof validation failed: V must be a point on the curve")
    }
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

    static public func calculateKeyingMaterial(n: BigInt, gx4: ECPoint, x2: BigInt, s: BigInt, B: ECPoint): BigInt {
    let k: ECPoint = ((B - gx4 * x2.multiply(s.mod(n))).multiply(x2))
    k = k.normalize()
    return k.getAffineXCoord().toBigInteger()
    }

    static public func calculateMacTag(participantId: String, partnerParticipantId: String, gx1: ECPoint, gx2: ECPoint, gx3: ECPoint, gx4: ECPoint, keyingMaterial: BigInt, digest: Digest): BigInt {
    let macKey: Array<Int8> = calculateMacKey(            keyingMaterial,            digest)
    let mac: HMac = HMac(digest)
    let macOutput: Array<Int8> = Array<Int8>(mac.getMacSize())
    mac.init(new KeyParameter(macKey))
    // * MacData = "KC_1_U" || participantId_Alice || participantId_Bob || gx1 || gx2 || gx3 || gx4.
    // updateMac(mac, "KC_1_U");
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
    // updateDigest(digest, "ECJPAKE_KC");
    let output: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(output, 0)
    return output
    }

    static public func validateMacTag(participantId: String, partnerParticipantId: String, gx1: ECPoint, gx2: ECPoint, gx3: ECPoint, gx4: ECPoint, keyingMaterial: BigInt, digest: Digest, partnerMacTag: BigInt) {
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

    static public func updateMac(mac: Mac, ecPoint: ECPoint) {
    let byteArray: Array<Int8> = ecPoint.getEncoded(true)
    mac.update(byteArray, 0, byteArray.size)
    byteArray.fill((byte)0)
    }

    static public func updateDigest(digest: Digest, ecPoint: ECPoint) {
    let byteArray: Array<Int8> = ecPoint.getEncoded(true)
    digest.update(byteArray, 0, byteArray.size)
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