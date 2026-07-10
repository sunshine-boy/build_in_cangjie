// HawkKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.hawk.HawkKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::hawk

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::hawk::HawkKeyGenerationParameters
use bouncycastle::pqc::crypto::hawk::HawkKeyPairGenerator
use bouncycastle::pqc::crypto::hawk::HawkParameters
use bouncycastle::pqc::crypto::hawk::HawkPrivateKeyParameters
use bouncycastle::pqc::crypto::hawk::HawkPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::HawkParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class HawkKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof HawkParameterSpec)        {
            HawkParameterSpec hawkParams = (HawkParameterSpec)paramSpec;
            return hawkParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            if (hawkParameters != null)
            {
                param = new HawkKeyGenerationParameters(random, hawkParameters);
            }
            else
            {
                param = new HawkKeyGenerationParameters(random, HawkParameters.Hawk_256);
            }

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: HawkPublicKeyParameters = (pair.getPublic() as HawkPublicKeyParameters)
    let priv: HawkPrivateKeyParameters = (pair.getPrivate() as HawkPrivateKeyParameters)
    return new KeyPair(new BCHawkPublicKey(pub), new BCHawkPrivateKey(priv))
    }

}