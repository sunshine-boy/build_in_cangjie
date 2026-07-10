// AIMerKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.aimer.AIMerKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::aimer

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::aimer::AIMerKeyGenerationParameters
use bouncycastle::pqc::crypto::aimer::AIMerKeyPairGenerator
use bouncycastle::pqc::crypto::aimer::AIMerParameters
use bouncycastle::pqc::crypto::aimer::AIMerPrivateKeyParameters
use bouncycastle::pqc::crypto::aimer::AIMerPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::AIMerParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class AIMerKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof AIMerParameterSpec)        {
            AIMerParameterSpec AIMerParams = (AIMerParameterSpec)paramSpec;
            return AIMerParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new AIMerKeyGenerationParameters(random, AIMerParameters.aimer128f);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: AIMerPublicKeyParameters = (pair.getPublic() as AIMerPublicKeyParameters)
    let priv: AIMerPrivateKeyParameters = (pair.getPrivate() as AIMerPrivateKeyParameters)
    return new KeyPair(new BCAIMerPublicKey(pub), new BCAIMerPrivateKey(priv))
    }

}