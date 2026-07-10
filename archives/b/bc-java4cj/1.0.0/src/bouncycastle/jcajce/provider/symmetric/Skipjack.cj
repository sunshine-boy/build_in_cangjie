// Skipjack.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.Skipjack
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::SkipjackEngine
use bouncycastle::crypto::macs::CBCBlockCipherMac
use bouncycastle::crypto::macs::CFBBlockCipherMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class Skipjack {

    public func engineToString(): String {
    return "Skipjack IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.SKIPJACK", PREFIX + "$ECB")
    provider.addAlgorithm("KeyGenerator.SKIPJACK", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameters.SKIPJACK", PREFIX + "$AlgParams")
    provider.addAlgorithm("Mac.SKIPJACKMAC", PREFIX + "$Mac")
    provider.addAlgorithm("Alg.Alias.Mac.SKIPJACK", "SKIPJACKMAC")
    provider.addAlgorithm("Mac.SKIPJACKMAC/CFB8", PREFIX + "$MacCFB8")
    provider.addAlgorithm("Alg.Alias.Mac.SKIPJACK/CFB8", "SKIPJACKMAC/CFB8")
    }

}