// Threefish.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.Threefish
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::ThreefishEngine
use bouncycastle::crypto::macs::CMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class Threefish {

    public func engineToString(): String {
    return "Threefish-256 IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Mac.Threefish-256CMAC", PREFIX + "$CMAC_256")
    provider.addAlgorithm("Mac.Threefish-512CMAC", PREFIX + "$CMAC_512")
    provider.addAlgorithm("Mac.Threefish-1024CMAC", PREFIX + "$CMAC_1024")
    provider.addAlgorithm("Cipher.Threefish-256", PREFIX + "$ECB_256")
    provider.addAlgorithm("Cipher.Threefish-512", PREFIX + "$ECB_512")
    provider.addAlgorithm("Cipher.Threefish-1024", PREFIX + "$ECB_1024")
    provider.addAlgorithm("KeyGenerator.Threefish-256", PREFIX + "$KeyGen_256")
    provider.addAlgorithm("KeyGenerator.Threefish-512", PREFIX + "$KeyGen_512")
    provider.addAlgorithm("KeyGenerator.Threefish-1024", PREFIX + "$KeyGen_1024")
    provider.addAlgorithm("AlgorithmParameters.Threefish-256", PREFIX + "$AlgParams_256")
    provider.addAlgorithm("AlgorithmParameters.Threefish-512", PREFIX + "$AlgParams_512")
    provider.addAlgorithm("AlgorithmParameters.Threefish-1024", PREFIX + "$AlgParams_1024")
    }

}