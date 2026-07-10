// MQOMKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.mqom.MQOMKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::mqom

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::mqom::MQOMKeyGenerationParameters
use bouncycastle::pqc::crypto::mqom::MQOMKeyPairGenerator
use bouncycastle::pqc::crypto::mqom::MQOMParameters
use bouncycastle::pqc::crypto::mqom::MQOMPrivateKeyParameters
use bouncycastle::pqc::crypto::mqom::MQOMPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::MQOMParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class MQOMKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof MQOMParameterSpec)        {
            return ((MQOMParameterSpec) paramSpec).getName() {
    }
    return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec))
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            MQOMParameters defaults = (mqomParameters != null) ? mqomParameters : MQOMParameters.mqom2_cat1_gf256_fast_r3;
            param = new MQOMKeyGenerationParameters(random, defaults);
            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: MQOMPublicKeyParameters = (pair.getPublic() as MQOMPublicKeyParameters)
    let priv: MQOMPrivateKeyParameters = (pair.getPrivate() as MQOMPrivateKeyParameters)
    return new KeyPair(new BCMQOMPublicKey(pub), new BCMQOMPrivateKey(priv))
    }

}