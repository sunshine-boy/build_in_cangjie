// CMCEKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.cmce.CMCEKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::cmce

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::cmce::CMCEKeyGenerationParameters
use bouncycastle::pqc::crypto::cmce::CMCEKeyPairGenerator
use bouncycastle::pqc::crypto::cmce::CMCEParameters
use bouncycastle::pqc::crypto::cmce::CMCEPrivateKeyParameters
use bouncycastle::pqc::crypto::cmce::CMCEPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::CMCEParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class CMCEKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof CMCEParameterSpec)        {
            CMCEParameterSpec cmceParams = (CMCEParameterSpec)paramSpec;

            return cmceParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new CMCEKeyGenerationParameters(random, CMCEParameters.mceliece8192128fr3);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: CMCEPublicKeyParameters = (pair.getPublic() as CMCEPublicKeyParameters)
    let priv: CMCEPrivateKeyParameters = (pair.getPrivate() as CMCEPrivateKeyParameters)
    return new KeyPair(new BCCMCEPublicKey(pub), new BCCMCEPrivateKey(priv))
    }

}