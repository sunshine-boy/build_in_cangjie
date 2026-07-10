// BIKEKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.bike.BIKEKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::bike

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::jcajce::spec::BIKEParameterSpec
use bouncycastle::pqc::legacy::bike::BIKEKeyGenerationParameters
use bouncycastle::pqc::legacy::bike::BIKEKeyPairGenerator
use bouncycastle::pqc::legacy::bike::BIKEParameters
use bouncycastle::pqc::legacy::bike::BIKEPrivateKeyParameters
use bouncycastle::pqc::legacy::bike::BIKEPublicKeyParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class BIKEKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof BIKEParameterSpec)        {
            BIKEParameterSpec bikeParams = (BIKEParameterSpec)paramSpec;
            return bikeParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new BIKEKeyGenerationParameters(random, BIKEParameters.bike128);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: BIKEPublicKeyParameters = (pair.getPublic() as BIKEPublicKeyParameters)
    let priv: BIKEPrivateKeyParameters = (pair.getPrivate() as BIKEPrivateKeyParameters)
    return new KeyPair(new BCBIKEPublicKey(pub), new BCBIKEPrivateKey(priv))
    }

}