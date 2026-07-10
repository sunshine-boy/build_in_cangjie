// FaestKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.faest.FaestKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::faest

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::faest::FaestKeyGenerationParameters
use bouncycastle::pqc::crypto::faest::FaestKeyPairGenerator
use bouncycastle::pqc::crypto::faest::FaestParameters
use bouncycastle::pqc::crypto::faest::FaestPrivateKeyParameters
use bouncycastle::pqc::crypto::faest::FaestPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::FaestParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class FaestKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof FaestParameterSpec)        {
            FaestParameterSpec faestParams = (FaestParameterSpec)paramSpec;
            return faestParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            if (faestParameters != null)
            {
                param = new FaestKeyGenerationParameters(random, faestParameters);
            }
            else
            {
                param = new FaestKeyGenerationParameters(random, FaestParameters.faest_128s);
            }

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: FaestPublicKeyParameters = (pair.getPublic() as FaestPublicKeyParameters)
    let priv: FaestPrivateKeyParameters = (pair.getPrivate() as FaestPrivateKeyParameters)
    return new KeyPair(new BCFaestPublicKey(pub), new BCFaestPrivateKey(priv))
    }

}