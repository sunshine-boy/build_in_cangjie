// SNTRUPrimeKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.ntruprime.SNTRUPrimeKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::ntruprime

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimeKeyGenerationParameters
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimeKeyPairGenerator
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimeParameters
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimePrivateKeyParameters
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimePublicKeyParameters
use bouncycastle::pqc::jcajce::spec::SNTRUPrimeParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class SNTRUPrimeKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof SNTRUPrimeParameterSpec)        {
            SNTRUPrimeParameterSpec frodoParams = (SNTRUPrimeParameterSpec)paramSpec;
            return frodoParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new SNTRUPrimeKeyGenerationParameters(random, SNTRUPrimeParameters.sntrup953);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: SNTRUPrimePublicKeyParameters = (pair.getPublic() as SNTRUPrimePublicKeyParameters)
    let priv: SNTRUPrimePrivateKeyParameters = (pair.getPrivate() as SNTRUPrimePrivateKeyParameters)
    return new KeyPair(new BCSNTRUPrimePublicKey(pub), new BCSNTRUPrimePrivateKey(priv))
    }

}