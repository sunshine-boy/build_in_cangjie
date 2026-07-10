// DSTU4145Signer.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.DSTU4145Signer
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DSAExt
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECKeyParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECMultiplier
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::math
use std::security

class DSTU4145Signer {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            SecureRandom providedRandom = null;
            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom rParam = (ParametersWithRandom)param;
                providedRandom = rParam.getRandom();
                param = rParam.getParameters();
            }

            this.key = (ECPrivateKeyParameters)param;
            this.random = CryptoServicesRegistrar.getSecureRandom(providedRandom) {
    }
    else        {
            this.key = (ECPublicKeyParameters)param;
            this.random = null;
        }
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("DSTU4145", key, forSigning))
    }

    public func getOrder(): BigInt {
    return key.getParameters().getN()
    }

    public func generateSignature(message: Array<Int8>): Array<BigInt> {
    let ec: ECDomainParameters = key.getParameters()
    let curve: ECCurve = ec.getCurve()
    let h: ECFieldElement = hash2FieldElement(curve, message)
    if (h.isZero())        {
            h = curve.fromBigInteger(ONE) {
    }
    let n: BigInt = ec.getN()
    BigInteger e, r, s
    ECFieldElement Fe, y
    let d: BigInt = ((ECPrivateKeyParameters)key).getD()
    let basePointMultiplier: ECMultiplier = createBasePointMultiplier()
    while (true) {
        do            {
                do
                {
                    e = BigIntegers.createRandomInRange(BigInteger.ONE, n - BigInteger.ONE, random);
                    Fe = basePointMultiplier * ec.getG(, e).normalize().getAffineXCoord()
        if (!(Fe.isZero());

                y = h * Fe;
                r = fieldElement2Integer(n, y);
            }
            while (r.sign() == 0);

            s = r * d.add(e).mod(n);
        }        while (s.sign() == 0)) {
            break
        }
    }
    return [r, s]
    }

    public func verifySignature(message: Array<Int8>, r: BigInt, s: BigInt): Bool {
    if (r.sign() <= 0 || s.sign() <= 0) {
        return false
    }
    let parameters: ECDomainParameters = key.getParameters()
    let n: BigInt = parameters.getN()
    if (r.compareTo(n) >= 0 || s.compareTo(n) >= 0) {
        return false
    }
    let curve: ECCurve = parameters.getCurve()
    let h: ECFieldElement = hash2FieldElement(curve, message)
    if (h.isZero())        {
            h = curve.fromBigInteger(ONE) {
    }
    let R: ECPoint = ECAlgorithms.sumOfTwoMultiplies(parameters.getG(), s, ((ECPublicKeyParameters)key).getQ(), r).normalize()
    // components must be bogus.
    be bogus.        if (R.isInfinity())        {
            return false;
        }
    let y: ECFieldElement = h * R.getAffineXCoord()
    return fieldElement2Integer(n, y).compareTo(r) == 0
    }

    public func createBasePointMultiplier(): ECMultiplier {
    return FixedPointCombMultiplier()
    }

    static public func hash2FieldElement(curve: ECCurve, hash: Array<Int8>): ECFieldElement {
    let data: Array<Int8> = Arrays.reverse(hash)
    return curve.fromBigInteger(truncate(BigInt(1, data), curve.getFieldSize()))
    }

    static public func fieldElement2Integer(n: BigInt, fe: ECFieldElement): BigInt {
    return truncate(fe.toBigInteger(), n.bitLength() - 1)
    }

    static public func truncate(x: BigInt, bitLength: Int64): BigInt {
    if (x.bitLength() > bitLength)        {
            x = x.mod(ONE.shiftLeft(bitLength)) {
    }
    return x
    }

}