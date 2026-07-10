// NTRULPRimeKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.ntruprime.NTRULPRimeKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::ntruprime

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::ntruprime::NTRULPRimeKeyGenerationParameters
use bouncycastle::pqc::crypto::ntruprime::NTRULPRimeKeyPairGenerator
use bouncycastle::pqc::crypto::ntruprime::NTRULPRimeParameters
use bouncycastle::pqc::crypto::ntruprime::NTRULPRimePrivateKeyParameters
use bouncycastle::pqc::crypto::ntruprime::NTRULPRimePublicKeyParameters
use bouncycastle::pqc::jcajce::spec::NTRULPRimeParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class NTRULPRimeKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof NTRULPRimeParameterSpec)        {
            NTRULPRimeParameterSpec frodoParams = (NTRULPRimeParameterSpec)paramSpec;
            return frodoParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new NTRULPRimeKeyGenerationParameters(random, NTRULPRimeParameters.ntrulpr953);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: NTRULPRimePublicKeyParameters = (pair.getPublic() as NTRULPRimePublicKeyParameters)
    let priv: NTRULPRimePrivateKeyParameters = (pair.getPrivate() as NTRULPRimePrivateKeyParameters)
    return new KeyPair(new BCNTRULPRimePublicKey(pub), new BCNTRULPRimePrivateKey(priv))
    }

}