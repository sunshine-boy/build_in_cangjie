// SymmetricAlgorithmProvider.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.SymmetricAlgorithmProvider
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class SymmetricAlgorithmProvider {

    public func addCMacAlgorithm(provider: ConfigurableProvider, algorithm: String, algorithmClassName: String, keyGeneratorClassName: String) {
    provider.addAlgorithm("Mac." + algorithm + "-CMAC", algorithmClassName)
    provider.addAlgorithm("Alg.Alias.Mac." + algorithm + "CMAC", algorithm + "-CMAC")
    provider.addAlgorithm("KeyGenerator." + algorithm + "-CMAC", keyGeneratorClassName)
    provider.addAlgorithm("Alg.Alias.KeyGenerator." + algorithm + "CMAC",  algorithm + "-CMAC")
    }

    public func addGMacAlgorithm(provider: ConfigurableProvider, algorithm: String, algorithmClassName: String, keyGeneratorClassName: String) {
    provider.addAlgorithm("Mac." + algorithm + "-GMAC", algorithmClassName)
    provider.addAlgorithm("Alg.Alias.Mac." + algorithm + "GMAC", algorithm + "-GMAC")
    provider.addAlgorithm("KeyGenerator." + algorithm + "-GMAC", keyGeneratorClassName)
    provider.addAlgorithm("Alg.Alias.KeyGenerator." + algorithm + "GMAC",  algorithm + "-GMAC")
    }

    public func addPoly1305Algorithm(provider: ConfigurableProvider, algorithm: String, algorithmClassName: String, keyGeneratorClassName: String) {
    provider.addAlgorithm("Mac.POLY1305-" + algorithm, algorithmClassName)
    provider.addAlgorithm("Alg.Alias.Mac.POLY1305" + algorithm, "POLY1305-" + algorithm)
    provider.addAlgorithm("KeyGenerator.POLY1305-" + algorithm, keyGeneratorClassName)
    provider.addAlgorithm("Alg.Alias.KeyGenerator.POLY1305" + algorithm, "POLY1305-" + algorithm)
    }

}