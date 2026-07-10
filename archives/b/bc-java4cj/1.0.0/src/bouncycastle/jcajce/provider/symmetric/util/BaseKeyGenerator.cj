// BaseKeyGenerator.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.util.BaseKeyGenerator
// 模块: bouncycastle::jcajce::provider::symmetric::util

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use javax::crypto::KeyGeneratorSpi
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::security

class BaseKeyGenerator {

    public func engineInit(params: AlgorithmParameterSpec, random: SecureRandom) {
    throw InvalidAlgorithmParameterException("Not Implemented")
    }

    public func engineGenerateKey(): SecretKey {
    if (uninitialised)        {
            engine.init(new KeyGenerationParameters(CryptoServicesRegistrar.getSecureRandom(), defaultKeySize)) {
        ;
            uninitialised = false
    }
    return new SecretKeySpec(engine.generateKey(), algName)
    }

}