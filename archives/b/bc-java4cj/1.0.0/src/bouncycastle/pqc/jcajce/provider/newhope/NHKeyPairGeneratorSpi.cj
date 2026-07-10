// NHKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.newhope.NHKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::newhope

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::pqc::crypto::newhope::NHKeyPairGenerator
use bouncycastle::pqc::crypto::newhope::NHPrivateKeyParameters
use bouncycastle::pqc::crypto::newhope::NHPublicKeyParameters
use std::security

class NHKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    if (strength != 1024)        {
            throw new IllegalArgumentException("strength must be 1024 bits") {
    }
    engine.init(new KeyGenerationParameters(random, 1024))
    initialised = true
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            engine.init(new KeyGenerationParameters(random, 1024)) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: NHPublicKeyParameters = (pair.getPublic() as NHPublicKeyParameters)
    let priv: NHPrivateKeyParameters = (pair.getPrivate() as NHPrivateKeyParameters)
    return new KeyPair(new BCNHPublicKey(pub), new BCNHPrivateKey(priv))
    }

}