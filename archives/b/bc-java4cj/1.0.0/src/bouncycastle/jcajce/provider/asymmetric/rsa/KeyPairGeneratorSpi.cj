// KeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.rsa.KeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::rsa

use bouncycastle::asn1::DERNull
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::RSAKeyPairGenerator
use bouncycastle::crypto::params::RSAKeyGenerationParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::PrimeCertaintyCalculator
use std::math
use std::security

class KeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    param = new RSAKeyGenerationParameters(defaultPublicExponent,            random, strength, PrimeCertaintyCalculator.getDefaultCertainty(strength))
    engine.init(param)
    }

    public func generateKeyPair(): KeyPair {
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: RSAKeyParameters = (pair.getPublic() as RSAKeyParameters)
    let priv: RSAPrivateCrtKeyParameters = (pair.getPrivate() as RSAPrivateCrtKeyParameters)
    return new KeyPair(new BCRSAPublicKey(algId, pub),            new BCRSAPrivateCrtKey(algId, priv))
    }

}