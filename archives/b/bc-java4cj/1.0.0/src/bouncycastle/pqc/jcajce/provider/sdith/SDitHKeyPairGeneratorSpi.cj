// SDitHKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.sdith.SDitHKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::sdith

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::sdith::SDitHKeyGenerationParameters
use bouncycastle::pqc::crypto::sdith::SDitHKeyPairGenerator
use bouncycastle::pqc::crypto::sdith::SDitHParameters
use bouncycastle::pqc::crypto::sdith::SDitHPrivateKeyParameters
use bouncycastle::pqc::crypto::sdith::SDitHPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::SDitHParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class SDitHKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof SDitHParameterSpec)        {
            return ((SDitHParameterSpec) paramSpec).getName() {
    }
    return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec))
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new SDitHKeyGenerationParameters(random,
                    sdithParameters != null ? sdithParameters : SDitHParameters.sdith_hypercube_cat1_gf256);
            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: SDitHPublicKeyParameters = (pair.getPublic() as SDitHPublicKeyParameters)
    let priv: SDitHPrivateKeyParameters = (pair.getPrivate() as SDitHPrivateKeyParameters)
    return new KeyPair(new BCSDitHPublicKey(pub), new BCSDitHPrivateKey(priv))
    }

}