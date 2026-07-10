// PicnicKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.picnic.PicnicKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::picnic

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::jcajce::spec::PicnicParameterSpec
use bouncycastle::pqc::legacy::picnic::PicnicKeyGenerationParameters
use bouncycastle::pqc::legacy::picnic::PicnicKeyPairGenerator
use bouncycastle::pqc::legacy::picnic::PicnicParameters
use bouncycastle::pqc::legacy::picnic::PicnicPrivateKeyParameters
use bouncycastle::pqc::legacy::picnic::PicnicPublicKeyParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class PicnicKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof PicnicParameterSpec)        {
            PicnicParameterSpec frodoParams = (PicnicParameterSpec)paramSpec;
            return frodoParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new PicnicKeyGenerationParameters(random, PicnicParameters.picnicl3ur);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: PicnicPublicKeyParameters = (pair.getPublic() as PicnicPublicKeyParameters)
    let priv: PicnicPrivateKeyParameters = (pair.getPrivate() as PicnicPrivateKeyParameters)
    return new KeyPair(new BCPicnicPublicKey(pub), new BCPicnicPrivateKey(priv))
    }

}