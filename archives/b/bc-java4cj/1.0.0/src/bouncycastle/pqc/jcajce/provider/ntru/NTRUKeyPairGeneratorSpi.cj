// NTRUKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.ntru.NTRUKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::ntru

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::ntru::NTRUKeyGenerationParameters
use bouncycastle::pqc::crypto::ntru::NTRUKeyPairGenerator
use bouncycastle::pqc::crypto::ntru::NTRUParameters
use bouncycastle::pqc::crypto::ntru::NTRUPrivateKeyParameters
use bouncycastle::pqc::crypto::ntru::NTRUPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::NTRUParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class NTRUKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof NTRUParameterSpec)        {
            NTRUParameterSpec frodoParams = (NTRUParameterSpec)paramSpec;
            return frodoParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new NTRUKeyGenerationParameters(random, NTRUParameters.ntruhps2048509);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: NTRUPublicKeyParameters = (pair.getPublic() as NTRUPublicKeyParameters)
    let priv: NTRUPrivateKeyParameters = (pair.getPrivate() as NTRUPrivateKeyParameters)
    return new KeyPair(new BCNTRUPublicKey(pub), new BCNTRUPrivateKey(priv))
    }

}