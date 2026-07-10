// SABERKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.saber.SABERKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::saber

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::saber::SABERKeyGenerationParameters
use bouncycastle::pqc::crypto::saber::SABERKeyPairGenerator
use bouncycastle::pqc::crypto::saber::SABERParameters
use bouncycastle::pqc::crypto::saber::SABERPrivateKeyParameters
use bouncycastle::pqc::crypto::saber::SABERPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::SABERParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class SABERKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof SABERParameterSpec)        {
            SABERParameterSpec saberParams = (SABERParameterSpec)paramSpec;
            return saberParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new SABERKeyGenerationParameters(random, SABERParameters.firesaberkem256r3);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: SABERPublicKeyParameters = (pair.getPublic() as SABERPublicKeyParameters)
    let priv: SABERPrivateKeyParameters = (pair.getPrivate() as SABERPrivateKeyParameters)
    return new KeyPair(new BCSABERPublicKey(pub), new BCSABERPrivateKey(priv))
    }

}