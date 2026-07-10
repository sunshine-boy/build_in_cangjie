// Zuc.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.Zuc
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::Zuc128Engine
use bouncycastle::crypto::engines::Zuc256Engine
use bouncycastle::crypto::macs::Zuc128Mac
use bouncycastle::crypto::macs::Zuc256Mac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseStreamCipher
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters

class Zuc {

    public func engineToString(): String {
    return "Zuc IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.ZUC-128", PREFIX + "$Zuc128")
    provider.addAlgorithm("KeyGenerator.ZUC-128", PREFIX + "$KeyGen128")
    provider.addAlgorithm("AlgorithmParameters.ZUC-128", PREFIX + "$AlgParams")
    provider.addAlgorithm("Cipher.ZUC-256", PREFIX + "$Zuc256")
    provider.addAlgorithm("KeyGenerator.ZUC-256", PREFIX + "$KeyGen256")
    provider.addAlgorithm("AlgorithmParameters.ZUC-256", PREFIX + "$AlgParams")
    provider.addAlgorithm("Mac.ZUC-128",  PREFIX + "$ZucMac128")
    provider.addAlgorithm("Mac.ZUC-256",  PREFIX + "$ZucMac256")
    provider.addAlgorithm("Alg.Alias.Mac.ZUC-256-128", "ZUC-256")
    provider.addAlgorithm("Mac.ZUC-256-64", PREFIX + "$ZucMac256_64")
    provider.addAlgorithm("Mac.ZUC-256-32", PREFIX + "$ZucMac256_32")
    }

}