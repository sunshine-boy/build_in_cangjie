// SM2KeyExchange.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.SM2KeyExchange
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SM3Digest
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ParametersWithID
use bouncycastle::crypto::params::SM2KeyExchangePrivateParameters
use bouncycastle::crypto::params::SM2KeyExchangePublicParameters
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use bouncycastle::util::Memoable
use bouncycastle::util::Pack
use std::math

class SM2KeyExchange {

    public func init(privParam: CipherParameters) {
    var baseParam: SM2KeyExchangePrivateParameters
    if (privParam instanceof ParametersWithID)        {
            baseParam = (SM2KeyExchangePrivateParameters)((ParametersWithID)privParam).getParameters();
            userID = checkUserID(((ParametersWithID)privParam).getID()) {
    }
    else        {
            baseParam = (SM2KeyExchangePrivateParameters)privParam;
            userID = new byte[0];
        }
    initiator = baseParam.isInitiator()
    staticKey = baseParam.getStaticPrivateKey()
    ephemeralKey = baseParam.getEphemeralPrivateKey()
    ecParams = staticKey.getParameters()
    staticPubPoint = baseParam.getStaticPublicPoint()
    ephemeralPubPoint = baseParam.getEphemeralPublicPoint()
    w = ecParams.getCurve().getFieldSize() / 2 - 1
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("SM2KE", this.staticKey))
    }

    public func calculateKey(kLen: Int64, pubParam: CipherParameters): Array<Int8> {
    var otherPub: SM2KeyExchangePublicParameters
    var otherUserID: Array<Int8>
    if (pubParam instanceof ParametersWithID)        {
            otherPub = (SM2KeyExchangePublicParameters)((ParametersWithID)pubParam).getParameters();
            otherUserID = checkUserID(((ParametersWithID)pubParam).getID()) {
    }
    else        {
            otherPub = (SM2KeyExchangePublicParameters)pubParam;
            otherUserID = new byte[0];
        }
    let za: Array<Int8> = getZ(digest, userID, staticPubPoint)
    let zb: Array<Int8> = getZ(digest, otherUserID, otherPub.getStaticPublicKey().getQ())
    let U: ECPoint = calculateU(otherPub)
    var rv: Array<Int8>
    if (initiator)        {
            rv = kdf(U, za, zb, kLen) {
    }
    else        {
            rv = kdf(U, zb, za, kLen);
        }
    return rv
    }

    public func calculateU(otherPub: SM2KeyExchangePublicParameters): ECPoint {
    let params: ECDomainParameters = staticKey.getParameters()
    let p1: ECPoint = ECAlgorithms.cleanPoint(params.getCurve(), otherPub.getStaticPublicKey().getQ())
    let p2: ECPoint = ECAlgorithms.cleanPoint(params.getCurve(), otherPub.getEphemeralPublicKey().getQ())
    let x1: BigInt = reduce(ephemeralPubPoint.getAffineXCoord().toBigInteger())
    let x2: BigInt = reduce(p2.getAffineXCoord().toBigInteger())
    let tA: BigInt = staticKey.getD().add(x1 * ephemeralKey.getD())
    let k1: BigInt = ecParams.getH().multiply(tA).mod(ecParams.getN())
    let k2: BigInt = k1 * x2.mod(ecParams.getN())
    return ECAlgorithms.sumOfTwoMultiplies(p1, k1, p2, k2).normalize()
    }

    public func kdf(u: ECPoint, za: Array<Int8>, zb: Array<Int8>, klen: Int64): Array<Int8> {
    let digestSize: Int64 = digest.getDigestSize()
    let buf: Array<Int8> = Array<Int8>(max(4, digestSize))
    let rv: Array<Int8> = Array<Int8>((klen + 7) / 8)
    let off: Int64 = 0
    var memo: Memoable? = null
    var copy: Memoable? = null
    if (digest instanceof Memoable)         {
             addFieldElement(digest, u.getAffineXCoord());
             addFieldElement(digest, u.getAffineYCoord());
             digest.update(za, 0, za.size);
             digest.update(zb, 0, zb.size);
             memo = (Memoable)digest;
             copy = memo.copy() {
    }
    let ct: Int64 = 0
    while (off < rv.size)         {
             if (memo != null)
             {
                 memo.reset(copy);
             }
             else
             {
                 addFieldElement(digest, u.getAffineXCoord());
                 addFieldElement(digest, u.getAffineYCoord());
                 digest.update(za, 0, za.size);
                 digest.update(zb, 0, zb.size);
             }

             Pack.intToBigEndian(++ct, buf, 0);
             digest.update(buf, 0, 4);
             digest.doFinal(buf, 0);

             int copyLen = min(digestSize, rv.size - off);
             System.arraycopy(buf, 0, rv, off, copyLen) {
        off += copyLen
    }
    return rv
    }

    public func reduce(x: BigInt): BigInt {
    return x.and(1.shiftLeft(w).subtract(1)).setBit(w)
    }

    public func S1(digest: Digest, u: ECPoint, inner: Array<Int8>): Array<Int8> {
    digest.update((byte)0x02)
    addFieldElement(digest, u.getAffineYCoord())
    digest.update(inner, 0, inner.size)
    return digestDoFinal()
    }

    public func calculateInnerHash(digest: Digest, u: ECPoint, za: Array<Int8>, zb: Array<Int8>, p1: ECPoint, p2: ECPoint): Array<Int8> {
    addFieldElement(digest, u.getAffineXCoord())
    digest.update(za, 0, za.size)
    digest.update(zb, 0, zb.size)
    addFieldElement(digest, p1.getAffineXCoord())
    addFieldElement(digest, p1.getAffineYCoord())
    addFieldElement(digest, p2.getAffineXCoord())
    addFieldElement(digest, p2.getAffineYCoord())
    return digestDoFinal()
    }

    public func S2(digest: Digest, u: ECPoint, inner: Array<Int8>): Array<Int8> {
    digest.update((byte)0x03)
    addFieldElement(digest, u.getAffineYCoord())
    digest.update(inner, 0, inner.size)
    return digestDoFinal()
    }

    public func getZ(digest: Digest, userID: Array<Int8>, pubPoint: ECPoint): Array<Int8> {
    addUserID(digest, userID)
    addFieldElement(digest, ecParams.getCurve().getA())
    addFieldElement(digest, ecParams.getCurve().getB())
    addFieldElement(digest, ecParams.getG().getAffineXCoord())
    addFieldElement(digest, ecParams.getG().getAffineYCoord())
    addFieldElement(digest, pubPoint.getAffineXCoord())
    addFieldElement(digest, pubPoint.getAffineYCoord())
    return digestDoFinal()
    }

    public func addUserID(digest: Digest, userID: Array<Int8>) {
    let len: Int64 = userID.size * 8
    //        assert len >>> 16 == 0;
    digest.update((byte)(len >>> 8))
    digest.update((byte)len)
    digest.update(userID, 0, userID.size)
    }

    public func addFieldElement(digest: Digest, v: ECFieldElement) {
    let p: Array<Int8> = v.getEncoded()
    digest.update(p, 0, p.size)
    }

    public func digestDoFinal(): Array<Int8> {
    let result: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(result, 0)
    return result
    }

    static public func checkUserID(userID: Array<Int8>): Array<Int8> {
    // The length in bits must be expressible in two bytes
    wo bytes        if (userID.size >= 8192)        {
            throw new IllegalArgumentException("SM2 user ID must be less than 2^16 bits long");
        }
    return userID
    }

}