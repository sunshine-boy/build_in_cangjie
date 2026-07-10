// SnovaKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.snova.SnovaKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::snova

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::snova::SnovaKeyGenerationParameters
use bouncycastle::pqc::crypto::snova::SnovaKeyPairGenerator
use bouncycastle::pqc::crypto::snova::SnovaParameters
use bouncycastle::pqc::crypto::snova::SnovaPrivateKeyParameters
use bouncycastle::pqc::crypto::snova::SnovaPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::SnovaParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class SnovaKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof SnovaParameterSpec)        {
            SnovaParameterSpec SnovaParams = (SnovaParameterSpec)paramSpec;
            return SnovaParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new SnovaKeyGenerationParameters(random, SnovaParameters.SNOVA_24_5_4_SSK);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: SnovaPublicKeyParameters = (pair.getPublic() as SnovaPublicKeyParameters)
    let priv: SnovaPrivateKeyParameters = (pair.getPrivate() as SnovaPrivateKeyParameters)
    return new KeyPair(new BCSnovaPublicKey(pub), new BCSnovaPrivateKey(priv))
    }

}