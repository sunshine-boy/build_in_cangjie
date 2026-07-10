// QRUOVKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.qruov.QRUOVKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::qruov

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::qruov::QRUOVKeyGenerationParameters
use bouncycastle::pqc::crypto::qruov::QRUOVKeyPairGenerator
use bouncycastle::pqc::crypto::qruov::QRUOVParameters
use bouncycastle::pqc::crypto::qruov::QRUOVPrivateKeyParameters
use bouncycastle::pqc::crypto::qruov::QRUOVPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::QRUOVParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class QRUOVKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof QRUOVParameterSpec)        {
            return Strings.toLowerCase(((QRUOVParameterSpec)paramSpec).getName()) {
    }
    return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec))
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            if (qruovParameters != null)
            {
                param = new QRUOVKeyGenerationParameters(random, qruovParameters);
            }
            else
            {
                param = new QRUOVKeyGenerationParameters(random, QRUOVParameters.qruov_1_q127_L3_v156_m54_shake);
            }
            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: QRUOVPublicKeyParameters = (pair.getPublic() as QRUOVPublicKeyParameters)
    let priv: QRUOVPrivateKeyParameters = (pair.getPrivate() as QRUOVPrivateKeyParameters)
    return new KeyPair(new BCQRUOVPublicKey(pub), new BCQRUOVPrivateKey(priv))
    }

}