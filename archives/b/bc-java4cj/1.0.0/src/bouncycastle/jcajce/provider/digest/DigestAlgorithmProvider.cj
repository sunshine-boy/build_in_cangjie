// DigestAlgorithmProvider.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.DigestAlgorithmProvider
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class DigestAlgorithmProvider {

    public func addHMACAlgorithm(provider: ConfigurableProvider, algorithm: String, algorithmClassName: String, keyGeneratorClassName: String) {
    let mainName: String = "HMAC" + algorithm
    provider.addAlgorithm("Mac." + mainName, algorithmClassName)
    provider.addAlgorithm("Alg.Alias.Mac.HMAC-" + algorithm, mainName)
    provider.addAlgorithm("Alg.Alias.Mac.HMAC/" + algorithm, mainName)
    provider.addAlgorithm("KeyGenerator." + mainName, keyGeneratorClassName)
    provider.addAlgorithm("Alg.Alias.KeyGenerator.HMAC-" + algorithm, mainName)
    provider.addAlgorithm("Alg.Alias.KeyGenerator.HMAC/" + algorithm, mainName)
    }

    public func addKMACAlgorithm(provider: ConfigurableProvider, algorithm: String, algorithmClassName: String, keyGeneratorClassName: String) {
    let mainName: String = "KMAC" + algorithm
    provider.addAlgorithm("Mac." + mainName, algorithmClassName)
    provider.addAlgorithm("KeyGenerator." + mainName, keyGeneratorClassName)
    provider.addAlgorithm("Alg.Alias.KeyGenerator.KMAC" + algorithm, mainName)
    }

    public func addHMACAlias(provider: ConfigurableProvider, algorithm: String, oid: ASN1ObjectIdentifier) {
    let mainName: String = "HMAC" + algorithm
    provider.addAlgorithm("Alg.Alias.Mac." + oid, mainName)
    provider.addAlgorithm("Alg.Alias.KeyGenerator." + oid, mainName)
    }

    public func addKMACAlias(provider: ConfigurableProvider, algorithm: String, oid: ASN1ObjectIdentifier) {
    let mainName: String = "KMAC" + algorithm
    provider.addAlgorithm("Alg.Alias.Mac." + oid, mainName)
    provider.addAlgorithm("Alg.Alias.KeyGenerator." + oid, mainName)
    }

}