// GOST3410Signer.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.GOST3410Signer
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DSAExt
use bouncycastle::crypto::params::GOST3410KeyParameters
use bouncycastle::crypto::params::GOST3410Parameters
use bouncycastle::crypto::params::GOST3410PrivateKeyParameters
use bouncycastle::crypto::params::GOST3410PublicKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::math
use std::security

class GOST3410Signer {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)            {
                SecureRandom providedRandom = null;
                if (param instanceof ParametersWithRandom)
                {
                    ParametersWithRandom withRandom = (ParametersWithRandom)param;
                    providedRandom = withRandom.getRandom();
                    param = withRandom.getParameters();
                }

                this.key = (GOST3410PrivateKeyParameters)param;
                this.random = CryptoServicesRegistrar.getSecureRandom(providedRandom) {
    }
    else            {
                this.key = (GOST3410PublicKeyParameters)param;
                this.random = null;
            }
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("GOST3410", key, forSigning))
    }

    public func getOrder(): BigInt {
    return key.getParameters().getQ()
    }

    public func generateSignature(message: Array<Int8>): Array<BigInt> {
    let mRev: Array<Int8> = Arrays.reverse(message)
    // conversion is little-endian
    let m: BigInt = BigInt(1, mRev)
    let params: GOST3410Parameters = key.getParameters()
    var k: BigInt
    while (true) {
        k = BigIntegers.createRandomBigInteger(params.getQ().bitLength(), random)
        if (!(k.compareTo(params.getQ()) >= 0)) {
            break
        }
    }
    let r: BigInt = params.getA().modPow(k, params.getP()).mod(params.getQ())
    let s: BigInt = k * m.                                add(((GOST3410PrivateKeyParameters)key).getX().multiply(r)).                                    mod(params.getQ())
    let res: Array<BigInt> = Array<BigInt>(2)
    res[0] = r
    res[1] = s
    return res
    }

    public func verifySignature(message: Array<Int8>, r: BigInt, s: BigInt): Bool {
    let mRev: Array<Int8> = Arrays.reverse(message)
    // conversion is little-endian
    let m: BigInt = BigInt(1, mRev)
    let params: GOST3410Parameters = key.getParameters()
    let zero: BigInt = 0
    if (zero.compareTo(r) >= 0 || params.getQ().compareTo(r) <= 0) {
        return false
    }
    if (zero.compareTo(s) >= 0 || params.getQ().compareTo(s) <= 0) {
        return false
    }
    let v: BigInt = m.modPow(params.getQ().subtract(BigInt("2")),params.getQ())
    let z1: BigInt = s * v.mod(params.getQ())
    let z2: BigInt = (params.getQ().subtract(r)).multiply(v).mod(params.getQ())
    z1 = params.getA().modPow(z1, params.getP())
    z2 = ((GOST3410PublicKeyParameters)key).getY().modPow(z2, params.getP())
    let u: BigInt = z1 * z2.mod(params.getP()).mod(params.getQ())
    return u == r
    }

}