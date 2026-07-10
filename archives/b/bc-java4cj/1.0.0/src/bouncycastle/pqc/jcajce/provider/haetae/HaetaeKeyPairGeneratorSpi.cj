// HaetaeKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.haetae.HaetaeKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::haetae

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::haetae::HAETAEKeyGenerationParameters
use bouncycastle::pqc::crypto::haetae::HAETAEKeyPairGenerator
use bouncycastle::pqc::crypto::haetae::HAETAEParameters
use bouncycastle::pqc::crypto::haetae::HAETAEPrivateKeyParameters
use bouncycastle::pqc::crypto::haetae::HAETAEPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::HaetaeParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class HaetaeKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof HaetaeParameterSpec)        {
            HaetaeParameterSpec haetaeParams = (HaetaeParameterSpec)paramSpec;
            return Strings.toLowerCase(haetaeParams.name) {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            if (haetaeParameters != null)
            {
                param = new HAETAEKeyGenerationParameters(random, haetaeParameters);
            }
            else
            {
                param = new HAETAEKeyGenerationParameters(random, HAETAEParameters.haetae2);
            }

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: HAETAEPublicKeyParameters = (pair.getPublic() as HAETAEPublicKeyParameters)
    let priv: HAETAEPrivateKeyParameters = (pair.getPrivate() as HAETAEPrivateKeyParameters)
    return new KeyPair(new BCHaetaePublicKey(pub), new BCHaetaePrivateKey(priv))
    }

}