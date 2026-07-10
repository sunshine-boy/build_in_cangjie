// XChaCha.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.XChaCha
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::XChaCha20Engine
use bouncycastle::crypto::modes::XChaCha20Poly1305
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseStreamCipher
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class XChaCha {

    public func engineToString(): String {
    return "XChaCha20 IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.XCHACHA20", PREFIX + "$Base")
    provider.addAlgorithm("KeyGenerator.XCHACHA20", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameters.XCHACHA20", PREFIX + "$AlgParams")
    provider.addAlgorithm("Cipher.XCHACHA20-POLY1305", PREFIX + "$BaseXC20P1305")
    provider.addAlgorithm("AlgorithmParameters.XCHACHA20-POLY1305", PREFIX + "$AlgParamsXC1305")
    provider.addAlgorithm("Alg.Alias.KeyGenerator.XCHACHA20-POLY1305", "XCHACHA20")
    }

}