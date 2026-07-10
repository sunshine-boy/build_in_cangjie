// FrodoKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.frodo.FrodoKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::frodo

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::frodo::FrodoKeyGenerationParameters
use bouncycastle::pqc::crypto::frodo::FrodoKeyPairGenerator
use bouncycastle::pqc::crypto::frodo::FrodoParameters
use bouncycastle::pqc::crypto::frodo::FrodoPrivateKeyParameters
use bouncycastle::pqc::crypto::frodo::FrodoPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::FrodoParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class FrodoKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof FrodoParameterSpec)        {
            FrodoParameterSpec frodoParams = (FrodoParameterSpec)paramSpec;
            return frodoParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new FrodoKeyGenerationParameters(random, FrodoParameters.frodokem1344shake);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: FrodoPublicKeyParameters = (pair.getPublic() as FrodoPublicKeyParameters)
    let priv: FrodoPrivateKeyParameters = (pair.getPrivate() as FrodoPrivateKeyParameters)
    return new KeyPair(new BCFrodoPublicKey(pub), new BCFrodoPrivateKey(priv))
    }

}