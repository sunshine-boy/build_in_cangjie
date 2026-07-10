// CMCEKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.cmce.CMCEKeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::cmce

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::CMCEKeyPairGenerator
use bouncycastle::crypto::params::CMCEKeyGenerationParameters
use bouncycastle::crypto::params::CMCEParameters
use bouncycastle::crypto::params::CMCEPrivateKeyParameters
use bouncycastle::crypto::params::CMCEPublicKeyParameters
use bouncycastle::jcajce::spec::CMCEParameterSpec
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use std::security

class CMCEKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new CMCEKeyGenerationParameters(random, CMCEParameters.mceliece460896);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: CMCEPublicKeyParameters = (pair.getPublic() as CMCEPublicKeyParameters)
    let priv: CMCEPrivateKeyParameters = (pair.getPrivate() as CMCEPrivateKeyParameters)
    return new KeyPair(new BCCMCEPublicKey(pub), new BCCMCEPrivateKey(priv))
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof CMCEParameterSpec)        {
            CMCEParameterSpec params = (CMCEParameterSpec)paramSpec;
            return params.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

}