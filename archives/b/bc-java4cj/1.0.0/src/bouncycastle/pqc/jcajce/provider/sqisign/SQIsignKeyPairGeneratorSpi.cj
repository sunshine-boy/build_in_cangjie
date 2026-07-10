// SQIsignKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.sqisign.SQIsignKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::sqisign

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::sqisign::SQIsignKeyGenerationParameters
use bouncycastle::pqc::crypto::sqisign::SQIsignKeyPairGenerator
use bouncycastle::pqc::crypto::sqisign::SQIsignParameters
use bouncycastle::pqc::crypto::sqisign::SQIsignPrivateKeyParameters
use bouncycastle::pqc::crypto::sqisign::SQIsignPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::SQIsignParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class SQIsignKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof SQIsignParameterSpec)        {
            SQIsignParameterSpec sqisignSpec = (SQIsignParameterSpec)paramSpec;
            return sqisignSpec.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new SQIsignKeyGenerationParameters(random, SQIsignParameters.sqisign_lvl1);
            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: SQIsignPublicKeyParameters = (pair.getPublic() as SQIsignPublicKeyParameters)
    let priv: SQIsignPrivateKeyParameters = (pair.getPrivate() as SQIsignPrivateKeyParameters)
    return new KeyPair(new BCSQIsignPublicKey(pub), new BCSQIsignPrivateKey(priv))
    }

}