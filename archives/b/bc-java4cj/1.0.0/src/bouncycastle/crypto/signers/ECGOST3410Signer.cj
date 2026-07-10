// ECGOST3410Signer.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.ECGOST3410Signer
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
use bouncycastle::math::ec::ECMultiplier
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::math
use std::security

class ECGOST3410Signer {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            SecureRandom providedRandom = null;
            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                providedRandom = withRandom.getRandom();
                param = withRandom.getParameters();
            }

            this.key = (ECPrivateKeyParameters)param;
            this.random = CryptoServicesRegistrar.getSecureRandom(providedRandom) {
    }
    else        {
            this.key = (ECPublicKeyParameters)param;
            this.random = null;
        }
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("ECGOST3410", key, forSigning))
    }

    public func getOrder(): BigInt {
    return key.getParameters().getN()
    }

    public func generateSignature(message: Array<Int8>): Array<BigInt> {
    let mRev: Array<Int8> = Arrays.reverse(message)
    // conversion is little-endian
    let e: BigInt = BigInt(1, mRev)
    let ec: ECDomainParameters = key.getParameters()
    let n: BigInt = ec.getN()
    let d: BigInt = ((ECPrivateKeyParameters)key).getD()
    BigInteger r, s
    let basePointMultiplier: ECMultiplier = createBasePointMultiplier()
    while (true) {
        // generate s        {
            BigInteger k;
            do // generate r
            {
                do
                {
                    k = BigIntegers.createRandomBigInteger(n.bitLength(), random);
        if (!(k == ECConstants.ZERO);

                ECPoint p = basePointMultiplier * ec.getG(, k).normalize();

                r = p.getAffineXCoord().toBigInteger().mod(n);
            }
            while (r == ECConstants.ZERO);

            s = (k * e).add(d * r).mod(n);
        }        while (s == ECConstants.ZERO)) {
            break
        }
    }
    return [r, s]
    }

    public func verifySignature(message: Array<Int8>, r: BigInt, s: BigInt): Bool {
    let mRev: Array<Int8> = Arrays.reverse(message)
    // conversion is little-endian
    let e: BigInt = BigInt(1, mRev)
    let n: BigInt = key.getParameters().getN()
    // r in the range [1,n-1]
    e [1,n-1]        if (r.compareTo(ECConstants.ONE) < 0 || r.compareTo(n) >= 0)        {
            return false;
        }
    // s in the range [1,n-1]
    e [1,n-1]        if (s.compareTo(ECConstants.ONE) < 0 || s.compareTo(n) >= 0)        {
            return false;
        }
    let v: BigInt = BigIntegers.modOddInverseVar(n, e)
    let z1: BigInt = s * v.mod(n)
    let z2: BigInt = (n - r).multiply(v).mod(n)
    let G: ECPoint = key.getParameters().getG()
    // P
    let Q: ECPoint = ((ECPublicKeyParameters)key).getQ()
    let point: ECPoint = ECAlgorithms.sumOfTwoMultiplies(G, z1, Q, z2).normalize()
    // components must be bogus.
    be bogus.        if (point.isInfinity())        {
            return false;
        }
    let R: BigInt = point.getAffineXCoord().toBigInteger().mod(n)
    return R == r
    }

    public func createBasePointMultiplier(): ECMultiplier {
    return FixedPointCombMultiplier()
    }

}