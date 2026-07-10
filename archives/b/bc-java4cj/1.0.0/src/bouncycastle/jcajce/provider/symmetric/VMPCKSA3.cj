// VMPCKSA3.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.VMPCKSA3
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::VMPCKSA3Engine
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseStreamCipher
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class VMPCKSA3 {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.VMPC-KSA3", PREFIX + "$Base")
    provider.addAlgorithm("KeyGenerator.VMPC-KSA3", PREFIX + "$KeyGen")
    }

}