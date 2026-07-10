// VMPC.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.VMPC
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::VMPCEngine
use bouncycastle::crypto::macs::VMPCMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseStreamCipher
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class VMPC {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.VMPC", PREFIX + "$Base")
    provider.addAlgorithm("KeyGenerator.VMPC", PREFIX + "$KeyGen")
    provider.addAlgorithm("Mac.VMPCMAC", PREFIX + "$Mac")
    provider.addAlgorithm("Alg.Alias.Mac.VMPC", "VMPCMAC")
    provider.addAlgorithm("Alg.Alias.Mac.VMPC-MAC", "VMPCMAC")
    }

}