// RC5.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.RC5
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::engines::RC532Engine
use bouncycastle::crypto::engines::RC564Engine
use bouncycastle::crypto::macs::CBCBlockCipherMac
use bouncycastle::crypto::macs::CFBBlockCipherMac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameterGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use javax::crypto::spec::IvParameterSpec
use std::security

class RC5 {

    public func engineInit(genParamSpec: AlgorithmParameterSpec, random: SecureRandom) {
    throw InvalidAlgorithmParameterException("No supported AlgorithmParameterSpec for RC5 parameter generation.")
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    let iv: Array<Int8> = Array<Int8>(8)
    if (random == null)            {
                random = CryptoServicesRegistrar.getSecureRandom() {
    }
    random.nextBytes(iv)
    var params: AlgorithmParameters
    try            {
                params = createParametersInstance("RC5");
                params.init(new IvParameterSpec(iv));
            }
    catch (Exception e)            {
                throw new RuntimeException(e.getMessage());
            }
    return params
    }

    public func engineToString(): String {
    return "RC5 IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.RC5", PREFIX + "$ECB32")
    provider.addAlgorithm("Alg.Alias.Cipher.RC5-32", "RC5")
    provider.addAlgorithm("Cipher.RC5-64", PREFIX + "$ECB64")
    provider.addAlgorithm("KeyGenerator.RC5", PREFIX + "$KeyGen32")
    provider.addAlgorithm("Alg.Alias.KeyGenerator.RC5-32", "RC5")
    provider.addAlgorithm("KeyGenerator.RC5-64", PREFIX + "$KeyGen64")
    provider.addAlgorithm("AlgorithmParameters.RC5", PREFIX + "$AlgParams")
    provider.addAlgorithm("AlgorithmParameters.RC5-64", PREFIX + "$AlgParams")
    provider.addAlgorithm("Mac.RC5MAC", PREFIX + "$Mac32")
    provider.addAlgorithm("Alg.Alias.Mac.RC5", "RC5MAC")
    provider.addAlgorithm("Mac.RC5MAC/CFB8", PREFIX + "$CFB8Mac32")
    provider.addAlgorithm("Alg.Alias.Mac.RC5/CFB8", "RC5MAC/CFB8")
    }

}