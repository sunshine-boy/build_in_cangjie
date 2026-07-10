// SPHINCSPlusKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.sphincsplus.SPHINCSPlusKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::sphincsplus

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::jcajce::spec::SPHINCSPlusParameterSpec
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusKeyGenerationParameters
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusKeyPairGenerator
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusParameters
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusPrivateKeyParameters
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusPublicKeyParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class SPHINCSPlusKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new SPHINCSPlusKeyGenerationParameters(random, SPHINCSPlusParameters.sha2_256s);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: SPHINCSPlusPublicKeyParameters = (pair.getPublic() as SPHINCSPlusPublicKeyParameters)
    let priv: SPHINCSPlusPrivateKeyParameters = (pair.getPrivate() as SPHINCSPlusPrivateKeyParameters)
    return new KeyPair(new BCSPHINCSPlusPublicKey(pub), new BCSPHINCSPlusPrivateKey(priv))
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof SPHINCSPlusParameterSpec)        {
            SPHINCSPlusParameterSpec params = (SPHINCSPlusParameterSpec)paramSpec;
            return params.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

}