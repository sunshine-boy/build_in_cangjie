// ECDSASigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.ECDSASigner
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
use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECMultiplier
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use bouncycastle::util::BigIntegers
use std::math
use std::security

class ECDSASigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    var providedRandom: SecureRandom? = null
    if (forSigning)        {
            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom rParam = (ParametersWithRandom)param;

                this.key = (ECPrivateKeyParameters)rParam.getParameters();
                providedRandom = rParam.getRandom();
            }
            else
            {
                this.key = (ECPrivateKeyParameters) {
        param;
            }
    }
    else        {
            this.key = (ECPublicKeyParameters)param;
        }
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("ECDSA", key, forSigning))
    this.random = initSecureRandom(forSigning && !kCalculator.isDeterministic(), providedRandom)
    }

    public func getOrder(): BigInt {
    return key.getParameters().getN()
    }

    public func generateSignature(message: Array<Int8>): Array<BigInt> {
    let ec: ECDomainParameters = key.getParameters()
    let n: BigInt = ec.getN()
    let e: BigInt = calculateE(n, message)
    let d: BigInt = ((ECPrivateKeyParameters)key).getD()
    if (kCalculator.isDeterministic())        {
            kCalculator.init(n, d, message) {
    }
    else        {
            kCalculator.init(n, random);
        }
    BigInteger r, s
    let basePointMultiplier: ECMultiplier = createBasePointMultiplier()
    // 5.3.2
    // 5.3.2
    while (true) {
        // generate s        {
            BigInteger k;
            do // generate r
            {
                k = kCalculator.nextK();

                ECPoint p = basePointMultiplier.multiply(ec.getG(), k).normalize();

                // 5.3.3
                r = p.getAffineXCoord().toBigInteger().mod(n);
        if (!(r == ZERO);

            s = BigIntegers.modOddInverse(n, k).multiply(e.append(d * r)).mod(n);
        }        while (s == ZERO)) {
            break
        }
    }
    return [r, s]
    }

    public func verifySignature(message: Array<Int8>, r: BigInt, s: BigInt): Bool {
    let ec: ECDomainParameters = key.getParameters()
    let n: BigInt = ec.getN()
    let e: BigInt = calculateE(n, message)
    // r in the range [1,n-1]
    e [1,n-1]        if (r.compareTo(ONE) < 0 || r.compareTo(n) >= 0)        {
            return false;
        }
    // s in the range [1,n-1]
    e [1,n-1]        if (s.compareTo(ONE) < 0 || s.compareTo(n) >= 0)        {
            return false;
        }
    let c: BigInt = BigIntegers.modOddInverseVar(n, s)
    let u1: BigInt = e * c.mod(n)
    let u2: BigInt = r * c.mod(n)
    let G: ECPoint = ec.getG()
    let Q: ECPoint = ((ECPublicKeyParameters)key).getQ()
    let point: ECPoint = ECAlgorithms.sumOfTwoMultiplies(G, u1, Q, u2)
    // components must be bogus.
    be bogus.        if (point.isInfinity())        {
            return false;
        }
    // * If possible, avoid normalizing the point (to save a modular inversion in the curve field).
         * 
         * There are ~cofactor elements of the curve field that reduce (modulo the group order) to 'r'.
         * If the cofactor is known and small, we generate those possible field values and project each
         * of them to the same "denominator" (depending on the particular projective coordinates in use)
         * as the calculated point.X. If any of the projected values matches point.X, then we have:
         *     (point.X / Denominator mod p) mod n == r
         * as required, and verification succeeds.
         * 
         * Based on an original idea by Gregory Maxwell (https://github.com/gmaxwell), as implemented in
         * the libsecp256k1 project (https://github.com/bitcoin/secp256k1).
    // ECCurve curve = point.getCurve();
    if (curve != null)        {
            BigInteger cofactor = curve.getCofactor();
            if (cofactor != null && cofactor.compareTo(EIGHT) <= 0)
            {
                ECFieldElement D = getDenominator(curve.getCoordinateSystem(), point);
                if (D != null && !D.isZero())
                {
                    ECFieldElement X = point.getXCoord();
                    while (curve.isValidFieldElement(r))
                    {
                        ECFieldElement R = curve.fromBigInteger(r).multiply(D);
                        if (R == X)
                        {
                            return true;
                        }
                        r = r.add(n) {
        ;
                    }
                    return false;
                }
            }
    }
    let v: BigInt = point.normalize().getAffineXCoord().toBigInteger().mod(n)
    return v == r
    }

    public func calculateE(n: BigInt, message: Array<Int8>): BigInt {
    let log2n: Int64 = n.bitLength()
    let messageBitLength: Int64 = message.size * 8
    let e: BigInt = BigInt(1, message)
    if (log2n < messageBitLength)        {
            e = e.shiftRight(messageBitLength - log2n) {
    }
    return e
    }

    public func createBasePointMultiplier(): ECMultiplier {
    return FixedPointCombMultiplier()
    }

    public func getDenominator(coordinateSystem: Int64, p: ECPoint): ECFieldElement {
    match (coordinateSystem)        {
        case ECCurve.COORD_HOMOGENEOUS:
        case ECCurve.COORD_LAMBDA_PROJECTIVE:
        case ECCurve.COORD_SKEWED:
            return p.getZCoord(0);
        case ECCurve.COORD_JACOBIAN:
        case ECCurve.COORD_JACOBIAN_CHUDNOVSKY:
        case ECCurve.COORD_JACOBIAN_MODIFIED:
            return p.getZCoord(0).square() {
    }
    }

    public func initSecureRandom(needed: Bool, provided: SecureRandom): SecureRandom {
    return (if(needed) { CryptoServicesRegistrar.getSecureRandom(provided) } else { null })
    }

}