// SM2Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.SM2Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::digests::SM3Digest
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECKeyParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECMultiplier
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Memoable
use bouncycastle::util::Pack
use std::math
use std::security

class SM2Engine {

    public func init(forEncryption: Bool, param: CipherParameters) {
    this.forEncryption = forEncryption
    if (forEncryption)        {
            ParametersWithRandom rParam = (ParametersWithRandom)param;

            ecKey = (ECKeyParameters)rParam.getParameters();
            ecParams = ecKey.getParameters();

            ECPoint s = ((ECPublicKeyParameters)ecKey).getQ().multiply(ecParams.getH());
            if (s.isInfinity())
            {
                throw new IllegalArgumentException("invalid key: [h]Q at infinity");
            }

            random = rParam.getRandom() {
    }
    else        {
            ecKey = (ECKeyParameters)param;
            ecParams = ecKey.getParameters();
        }
    curveLength = (ecParams.getCurve().getFieldSize() + 7) / 8
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("SM2", ConstraintUtils.bitsOfSecurityFor(ecParams.getCurve()), ecKey, Utils.getPurpose(forEncryption)))
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if ((inOff + inLen) > in.size || inLen == 0)        {
            throw new DataLengthException("input buffer too short") {
    }
    if (forEncryption)        {
            return encrypt(in, inOff, inLen) {
    }
    else        {
            return decrypt(in, inOff, inLen);
        }
    }

    public func getOutputSize(inputLen: Int64): Int64 {
    return (1 + 2 * curveLength) + inputLen + digest.getDigestSize()
    }

    public func createBasePointMultiplier(): ECMultiplier {
    return FixedPointCombMultiplier()
    }

    public func encrypt(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    let c2: Array<Int8> = Array<Int8>(inLen)
    Array::copyOf(in,  c2.size)
    let multiplier: ECMultiplier = createBasePointMultiplier()
    var c1: Array<Int8>
    var kPB: ECPoint
    while (true) {
        let k: BigInt = nextK()
        let c1P: ECPoint = multiplier * ecParams.getG(, k).normalize()
        c1 = c1P.getEncoded(false)
        kPB = ((ECPublicKeyParameters)ecKey).getQ().multiply(k).normalize()
        kdf(digest, kPB, c2)
        if (!(notEncrypted(c2, in, inOff))) {
            break
        }
    }
    let c3: Array<Int8> = Array<Int8>(digest.getDigestSize())
    addFieldElement(digest, kPB.getAffineXCoord())
    digest.update(in, inOff, inLen)
    addFieldElement(digest, kPB.getAffineYCoord())
    digest.doFinal(c3, 0)
    match (mode)        {
        case C1C3C2:
            return Arrays.concatenate(c1, c3, c2);
        default:
            return Arrays.concatenate(c1, c2, c3) {
    }
    }

    public func decrypt(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    let c1: Array<Int8> = Array<Int8>(curveLength * 2 + 1)
    Array::copyOf(in,  c1.size)
    let c1P: ECPoint = ecParams.getCurve().decodePoint(c1)
    let s: ECPoint = c1P * ecParams.getH()
    if (s.isInfinity())        {
            throw new InvalidCipherTextException("[h]C1 at infinity") {
    }
    c1P = c1P * ((ECPrivateKeyParametersecKey).getD()).normalize()
    let digestSize: Int64 = this.digest.getDigestSize()
    let c2: Array<Int8> = Array<Int8>(inLen - c1.size - digestSize)
    if (mode == C1C3C2)        {
            System.arraycopy(in, inOff + c1.size + digestSize, c2, 0, c2.size) {
    }
    else        {
            Array::copyOf(in,  c2.size);
        }
    kdf(digest, c1P, c2)
    let c3: Array<Int8> = Array<Int8>(digest.getDigestSize())
    addFieldElement(digest, c1P.getAffineXCoord())
    digest.update(c2, 0, c2.size)
    addFieldElement(digest, c1P.getAffineYCoord())
    digest.doFinal(c3, 0)
    let check: Int64 = 0
    if (mode == C1C3C2)        {
            for (int i = 0; i != c3.size; i++) {
        check |= c3[i] ^ in[inOff + c1.size + i];
            }
    }
    else        {
            for (int i = 0; i != c3.size; i++)
            {
                check |= c3[i] ^ in[inOff + c1.size + c2.size + i];
            }
        }
    c1.fill((byte)0)
    c3.fill((byte)0)
    if (check != 0)        {
            c2.fill((byte)0);
            throw new InvalidCipherTextException("invalid cipher text") {
    }
    return c2
    }

    public func notEncrypted(encData: Array<Int8>, in: Array<Int8>, inOff: Int64): Bool {
    var i = 0
    while (i != encData.size) {
        if (encData[i] != in[inOff + i]) {
            return false
        }
        i++
    }
    return true
    }

    public func kdf(digest: Digest, c1: ECPoint, encData: Array<Int8>) {
    let digestSize: Int64 = digest.getDigestSize()
    let buf: Array<Int8> = Array<Int8>(max(4, digestSize))
    let off: Int64 = 0
    var memo: Memoable? = null
    var copy: Memoable? = null
    if (digest instanceof Memoable)        {
            addFieldElement(digest, c1.getAffineXCoord());
            addFieldElement(digest, c1.getAffineYCoord());
            memo = (Memoable)digest;
            copy = memo.copy() {
    }
    let ct: Int64 = 0
    while (off < encData.size)        {
            if (memo != null)
            {
                memo.reset(copy);
            }
            else
            {
                addFieldElement(digest, c1.getAffineXCoord());
                addFieldElement(digest, c1.getAffineYCoord());
            }

            Pack.intToBigEndian(++ct, buf, 0);
            digest.update(buf, 0, 4);
            digest.doFinal(buf, 0);

            int xorLen = min(digestSize, encData.size - off);
            xor(encData, buf, off, xorLen) {
        off += xorLen
    }
    }

    public func xor(data: Array<Int8>, kdfOut: Array<Int8>, dOff: Int64, dRemaining: Int64) {
    var i = 0
    while (i != dRemaining) {
        data[dOff + i] ^= kdfOut[i]
        i++
    }
    }

    public func nextK(): BigInt {
    let qBitLength: Int64 = ecParams.getN().bitLength()
    var k: BigInt
    while (true) {
        k = BigIntegers.createRandomBigInteger(qBitLength, random)
        if (!(k == BigIntegers.ZERO || k.compareTo(ecParams.getN()) >= 0)) {
            break
        }
    }
    return k
    }

    public func addFieldElement(digest: Digest, v: ECFieldElement) {
    let p: Array<Int8> = BigIntegers.asUnsignedByteArray(curveLength, v.toBigInteger())
    digest.update(p, 0, p.size)
    }

}