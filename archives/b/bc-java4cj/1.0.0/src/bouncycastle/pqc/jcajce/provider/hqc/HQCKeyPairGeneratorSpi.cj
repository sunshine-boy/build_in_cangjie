// HQCKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.hqc.HQCKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::hqc

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::hqc::HQCKeyGenerationParameters
use bouncycastle::pqc::crypto::hqc::HQCKeyPairGenerator
use bouncycastle::pqc::crypto::hqc::HQCParameters
use bouncycastle::pqc::crypto::hqc::HQCPrivateKeyParameters
use bouncycastle::pqc::crypto::hqc::HQCPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::HQCParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class HQCKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof HQCParameterSpec)        {
            HQCParameterSpec hqcParams = (HQCParameterSpec)paramSpec;
            return hqcParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new HQCKeyGenerationParameters(random, HQCParameters.hqc128);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: HQCPublicKeyParameters = (pair.getPublic() as HQCPublicKeyParameters)
    let priv: HQCPrivateKeyParameters = (pair.getPrivate() as HQCPrivateKeyParameters)
    return new KeyPair(new BCHQCPublicKey(pub), new BCHQCPrivateKey(priv))
    }

}