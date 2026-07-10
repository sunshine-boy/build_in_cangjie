// CAST6.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.CAST6
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::CAST6Engine
use bouncycastle::crypto::generators::Poly1305KeyGenerator
use bouncycastle::crypto::macs::GMac
use bouncycastle::crypto::modes::GCMBlockCipher
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BlockCipherProvider
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters

class CAST6 {

    public func get(): BlockCipher {
    return CAST6Engine()
    }

    public func engineToString(): String {
    return "CAST6 IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.CAST6", PREFIX + "$ECB")
    provider.addAlgorithm("KeyGenerator.CAST6", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameters.CAST6", PREFIX + "$AlgParams")
    addGMacAlgorithm(provider, "CAST6", PREFIX + "$GMAC", PREFIX + "$KeyGen")
    addPoly1305Algorithm(provider, "CAST6", PREFIX + "$Poly1305", PREFIX + "$Poly1305KeyGen")
    }

}