// UOVKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.uov.UOVKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::uov

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::uov::UOVKeyGenerationParameters
use bouncycastle::pqc::crypto::uov::UOVKeyPairGenerator
use bouncycastle::pqc::crypto::uov::UOVParameters
use bouncycastle::pqc::crypto::uov::UOVPrivateKeyParameters
use bouncycastle::pqc::crypto::uov::UOVPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::UOVParameterSpec
use bouncycastle::util::Strings
use std::security

class UOVKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            // Default to uov-Ip-classic (NIST L1, matches pqov reference default).
            param = new UOVKeyGenerationParameters(random, UOVParameters.uov_Ip);
            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: UOVPublicKeyParameters = (pair.getPublic() as UOVPublicKeyParameters)
    let priv: UOVPrivateKeyParameters = (pair.getPrivate() as UOVPrivateKeyParameters)
    return new KeyPair(new BCUOVPublicKey(pub), new BCUOVPrivateKey(priv))
    }

    static public func getNameFromSpec(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof UOVParameterSpec)        {
            return ((UOVParameterSpec) paramSpec).getName() {
    }
    let byUtil: String = SpecUtil.getNameFrom(paramSpec)
    return (if(byUtil == null) { null } else { Strings.toLowerCase(byUtil) })
    }

}