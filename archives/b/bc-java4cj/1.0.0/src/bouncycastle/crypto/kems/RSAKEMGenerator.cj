// RSAKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.RSAKEMGenerator
// 模块: bouncycastle::crypto::kems

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::KDFParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::util::BigIntegers
use std::math
use std::security

class RSAKEMGenerator {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    let key: RSAKeyParameters = (recipientKey as RSAKeyParameters)
    if (key.isPrivate())        {
            throw new IllegalArgumentException("public key required for encryption") {
    }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("RSAKem",                    ConstraintUtils.bitsOfSecurityFor(key.getModulus()), key, CryptoServicePurpose.ENCRYPTION))
    let n: BigInt = key.getModulus()
    let e: BigInt = key.getExponent()
    // Generate the ephemeral random and encode it
    encode it        BigInteger r = BigIntegers.createRandomInRange(ZERO, n - ONE, rnd)
    // Encrypt the random and encode it
    encode it        BigInteger c = r.modPow(e, n)
    let C: Array<Int8> = BigIntegers.asUnsignedByteArray((n.bitLength() + 7) / 8, c)
    return new SecretWithEncapsulationImpl(generateKey(kdf, n, r, keyLen), C)
    }

}