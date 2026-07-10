// FalconKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.falcon.FalconKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::falcon

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::falcon::FalconKeyGenerationParameters
use bouncycastle::pqc::crypto::falcon::FalconKeyPairGenerator
use bouncycastle::pqc::crypto::falcon::FalconParameters
use bouncycastle::pqc::crypto::falcon::FalconPrivateKeyParameters
use bouncycastle::pqc::crypto::falcon::FalconPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::FalconParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class FalconKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof FalconParameterSpec)        {
            FalconParameterSpec falconParams = (FalconParameterSpec)paramSpec;
            return falconParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            if (falconParameters != null)
            {
                param = new FalconKeyGenerationParameters(random, falconParameters);
            }
            else
            {
                param = new FalconKeyGenerationParameters(random, FalconParameters.falcon_512);
            }

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: FalconPublicKeyParameters = (pair.getPublic() as FalconPublicKeyParameters)
    let priv: FalconPrivateKeyParameters = (pair.getPrivate() as FalconPrivateKeyParameters)
    return new KeyPair(new BCFalconPublicKey(pub), new BCFalconPrivateKey(priv))
    }

}