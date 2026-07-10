// Shacal2.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.Shacal2
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::engines::Shacal2Engine
use bouncycastle::crypto::macs::CMac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameterGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BlockCipherProvider
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use javax::crypto::spec::IvParameterSpec
use std::security

class Shacal2 {

    public func get(): BlockCipher {
    return Shacal2Engine()
    }

    public func engineInit(genParamSpec: AlgorithmParameterSpec, random: SecureRandom) {
    throw InvalidAlgorithmParameterException("No supported AlgorithmParameterSpec for Shacal2 parameter generation.")
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    let iv: Array<Int8> = Array<Int8>(32)
    // block size 256
    if (random == null)            {
                random = CryptoServicesRegistrar.getSecureRandom() {
    }
    random.nextBytes(iv)
    var params: AlgorithmParameters
    try            {
                params = createParametersInstance("Shacal2");
                params.init(new IvParameterSpec(iv));
            }
    catch (Exception e)            {
                throw new RuntimeException(e.getMessage());
            }
    return params
    }

    public func engineToString(): String {
    return "Shacal2 IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Mac.Shacal-2CMAC", PREFIX + "$CMAC")
    provider.addAlgorithm("Cipher.Shacal2", PREFIX + "$ECB")
    provider.addAlgorithm("Cipher.SHACAL-2", PREFIX + "$ECB")
    provider.addAlgorithm("KeyGenerator.Shacal2", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameterGenerator.Shacal2", PREFIX + "$AlgParamGen")
    provider.addAlgorithm("AlgorithmParameters.Shacal2", PREFIX + "$AlgParams")
    provider.addAlgorithm("KeyGenerator.SHACAL-2", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameterGenerator.SHACAL-2", PREFIX + "$AlgParamGen")
    provider.addAlgorithm("AlgorithmParameters.SHACAL-2", PREFIX + "$AlgParams")
    }

}