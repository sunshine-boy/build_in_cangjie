// ECIESKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.ECIESKEMGenerator
// 模块: bouncycastle::crypto::kems

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::KDFParameters
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECMultiplier
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::math
use std::security

class ECIESKEMGenerator {

    public func createBasePointMultiplier(): ECMultiplier {
    return FixedPointCombMultiplier()
    }

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    if (!(recipientKey instanceof ECPublicKeyParameters))        {
            throw new IllegalArgumentException("EC public key required") {
    }
    let ecPubKey: ECPublicKeyParameters = (recipientKey as ECPublicKeyParameters)
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("ECIESKem",            ConstraintUtils.bitsOfSecurityFor(ecPubKey.getParameters().getCurve()), recipientKey, CryptoServicePurpose.ENCRYPTION))
    let ecParams: ECDomainParameters = ecPubKey.getParameters()
    let curve: ECCurve = ecParams.getCurve()
    let n: BigInt = ecParams.getN()
    let h: BigInt = ecParams.getH()
    // Generate the ephemeral key pair
    key pair        BigInteger r = BigIntegers.createRandomInRange(ONE, n, rnd)
    // Compute the static-ephemeral key agreement
    (if(agreement        BigInteger rPrime = OldCofactorMode) { r * h.mod(n) } else { r })
    let basePointMultiplier: ECMultiplier = createBasePointMultiplier()
    ECPoint[] ghTilde = new ECPoint[]{
            basePointMultiplier * ecParams.getG(, r),
            ecPubKey.getQ().multiply(rPrime)
        }
    // NOTE: More efficient than normalizing each individually
    ividually        curve.normalizeAll(ghTilde)
    let gTilde: ECPoint = ghTilde[0], hTilde = ghTilde[1]
    // Encode the ephemeral public key
    ublic key        byte[] C = gTilde.getEncoded(false)
    let enc: Array<Int8> = Array<Int8>(C.size)
    Array::copyOf(C,  C.size)
    // Encode the shared secret value
    ret value        byte[] PEH = hTilde.getAffineXCoord().getEncoded()
    return new SecretWithEncapsulationImpl(deriveKey(SingleHashMode, kdf, this.keySize, C, PEH), enc)
    }

}