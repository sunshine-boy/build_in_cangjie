// RC6.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.RC6
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::engines::RC6Engine
use bouncycastle::crypto::generators::Poly1305KeyGenerator
use bouncycastle::crypto::macs::GMac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::modes::CFBBlockCipher
use bouncycastle::crypto::modes::GCMBlockCipher
use bouncycastle::crypto::modes::OFBBlockCipher
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameterGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BlockCipherProvider
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use javax::crypto::spec::IvParameterSpec
use std::security

class RC6 {

    public func get(): BlockCipher {
    return RC6Engine()
    }

    public func engineInit(genParamSpec: AlgorithmParameterSpec, random: SecureRandom) {
    throw InvalidAlgorithmParameterException("No supported AlgorithmParameterSpec for RC6 parameter generation.")
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    let iv: Array<Int8> = Array<Int8>(16)
    if (random == null)            {
                random = CryptoServicesRegistrar.getSecureRandom() {
    }
    random.nextBytes(iv)
    var params: AlgorithmParameters
    try            {
                params = createParametersInstance("RC6");
                params.init(new IvParameterSpec(iv));
            }
    catch (Exception e)            {
                throw new RuntimeException(e.getMessage());
            }
    return params
    }

    public func engineToString(): String {
    return "RC6 IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.RC6", PREFIX + "$ECB")
    provider.addAlgorithm("KeyGenerator.RC6", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameters.RC6", PREFIX + "$AlgParams")
    addGMacAlgorithm(provider, "RC6", PREFIX + "$GMAC", PREFIX + "$KeyGen")
    addPoly1305Algorithm(provider, "RC6", PREFIX + "$Poly1305", PREFIX + "$Poly1305KeyGen")
    }

}