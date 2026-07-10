// LMSKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.lms.LMSKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::lms

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::pqc::crypto::lms::HSSKeyGenerationParameters
use bouncycastle::pqc::crypto::lms::HSSKeyPairGenerator
use bouncycastle::pqc::crypto::lms::HSSPrivateKeyParameters
use bouncycastle::pqc::crypto::lms::HSSPublicKeyParameters
use bouncycastle::pqc::crypto::lms::LMOtsParameters
use bouncycastle::pqc::crypto::lms::LMSKeyGenerationParameters
use bouncycastle::pqc::crypto::lms::LMSKeyPairGenerator
use bouncycastle::pqc::crypto::lms::LMSParameters
use bouncycastle::pqc::crypto::lms::LMSPrivateKeyParameters
use bouncycastle::pqc::crypto::lms::LMSPublicKeyParameters
use bouncycastle::pqc::crypto::lms::LMSigParameters
use bouncycastle::pqc::jcajce::spec::LMSHSSKeyGenParameterSpec
use bouncycastle::pqc::jcajce::spec::LMSHSSParameterSpec
use bouncycastle::pqc::jcajce::spec::LMSKeyGenParameterSpec
use bouncycastle::pqc::jcajce::spec::LMSParameterSpec
use std::security

class LMSKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new LMSKeyGenerationParameters(new LMSParameters(LMSigParameters.lms_sha256_n32_h10, LMOtsParameters.sha256_n32_w2), random);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    if (engine instanceof LMSKeyPairGenerator)        {
            LMSPublicKeyParameters pub = (LMSPublicKeyParameters)pair.getPublic();
            LMSPrivateKeyParameters priv = (LMSPrivateKeyParameters)pair.getPrivate();

            return new KeyPair(new BCLMSPublicKey(pub), new BCLMSPrivateKey(priv)) {
    }
    else        {
            HSSPublicKeyParameters pub = (HSSPublicKeyParameters)pair.getPublic();
            HSSPrivateKeyParameters priv = (HSSPrivateKeyParameters)pair.getPrivate();

            return new KeyPair(new BCLMSPublicKey(pub), new BCLMSPrivateKey(priv));
        }
    }

}