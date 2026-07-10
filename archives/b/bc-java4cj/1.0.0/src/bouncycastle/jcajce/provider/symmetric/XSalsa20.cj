// XSalsa20.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.XSalsa20
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::XSalsa20Engine
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseStreamCipher
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class XSalsa20 {

    public func engineToString(): String {
    return "XSalsa20 IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.XSALSA20", PREFIX + "$Base")
    provider.addAlgorithm("KeyGenerator.XSALSA20", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameters.XSALSA20", PREFIX + "$AlgParams")
    }

}