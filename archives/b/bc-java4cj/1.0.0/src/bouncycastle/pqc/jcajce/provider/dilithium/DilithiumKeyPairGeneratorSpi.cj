// DilithiumKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.dilithium.DilithiumKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::dilithium

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumKeyGenerationParameters
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumKeyPairGenerator
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumParameters
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumPrivateKeyParameters
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::DilithiumParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class DilithiumKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof DilithiumParameterSpec)        {
            DilithiumParameterSpec dilithiumParams = (DilithiumParameterSpec)paramSpec;
            return dilithiumParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            if (dilithiumParameters != null)
            {
                param = new DilithiumKeyGenerationParameters(random, dilithiumParameters);
            }
            else
            {
                param = new DilithiumKeyGenerationParameters(random, DilithiumParameters.dilithium3);
            }

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: DilithiumPublicKeyParameters = (pair.getPublic() as DilithiumPublicKeyParameters)
    let priv: DilithiumPrivateKeyParameters = (pair.getPrivate() as DilithiumPrivateKeyParameters)
    return new KeyPair(new BCDilithiumPublicKey(pub), new BCDilithiumPrivateKey(priv))
    }

}