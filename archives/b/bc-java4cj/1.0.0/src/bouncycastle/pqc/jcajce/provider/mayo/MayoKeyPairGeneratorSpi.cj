// MayoKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.mayo.MayoKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::mayo

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::mayo::MayoKeyGenerationParameters
use bouncycastle::pqc::crypto::mayo::MayoKeyPairGenerator
use bouncycastle::pqc::crypto::mayo::MayoParameters
use bouncycastle::pqc::crypto::mayo::MayoPrivateKeyParameters
use bouncycastle::pqc::crypto::mayo::MayoPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::MayoParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class MayoKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof MayoParameterSpec)        {
            MayoParameterSpec MayoParams = (MayoParameterSpec)paramSpec;
            return MayoParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new MayoKeyGenerationParameters(random, MayoParameters.mayo1);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: MayoPublicKeyParameters = (pair.getPublic() as MayoPublicKeyParameters)
    let priv: MayoPrivateKeyParameters = (pair.getPrivate() as MayoPrivateKeyParameters)
    return new KeyPair(new BCMayoPublicKey(pub), new BCMayoPrivateKey(priv))
    }

}