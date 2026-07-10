// KeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.gost.KeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::gost

use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::GOST3410KeyPairGenerator
use bouncycastle::crypto::params::GOST3410KeyGenerationParameters
use bouncycastle::crypto::params::GOST3410Parameters
use bouncycastle::crypto::params::GOST3410PrivateKeyParameters
use bouncycastle::crypto::params::GOST3410PublicKeyParameters
use bouncycastle::jce::spec::GOST3410ParameterSpec
use bouncycastle::jce::spec::GOST3410PublicKeyParameterSetSpec
use std::security

class KeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    this.strength = strength
    this.random = random
    }

    public func init(gParams: GOST3410ParameterSpec, random: SecureRandom) {
    let spec: GOST3410PublicKeyParameterSetSpec = gParams.getPublicKeyParameters()
    param = new GOST3410KeyGenerationParameters(random, new GOST3410Parameters(spec.getP(), spec.getQ(), spec.getA()))
    engine.init(param)
    initialised = true
    gost3410Params = gParams
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            init(new GOST3410ParameterSpec(CryptoProObjectIdentifiers.gostR3410_94_CryptoPro_A.getId()), CryptoServicesRegistrar.getSecureRandom()) {
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: GOST3410PublicKeyParameters = (pair.getPublic() as GOST3410PublicKeyParameters)
    let priv: GOST3410PrivateKeyParameters = (pair.getPrivate() as GOST3410PrivateKeyParameters)
    return new KeyPair(new BCGOST3410PublicKey(pub, gost3410Params), new BCGOST3410PrivateKey(priv, gost3410Params))
    }

}