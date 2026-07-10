// Blowfish.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.Blowfish
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::BlowfishEngine
use bouncycastle::crypto::macs::CMac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class Blowfish {

    public func engineToString(): String {
    return "Blowfish IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Mac.BLOWFISHCMAC", PREFIX + "$CMAC")
    provider.addAlgorithm("Cipher.BLOWFISH", PREFIX + "$ECB")
    provider.addAlgorithm("Cipher", MiscObjectIdentifiers.cryptlib_algorithm_blowfish_CBC, PREFIX + "$CBC")
    provider.addAlgorithm("KeyGenerator.BLOWFISH", PREFIX + "$KeyGen")
    provider.addAlgorithm("Alg.Alias.KeyGenerator", MiscObjectIdentifiers.cryptlib_algorithm_blowfish_CBC, "BLOWFISH")
    provider.addAlgorithm("AlgorithmParameters.BLOWFISH", PREFIX + "$AlgParams")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters", MiscObjectIdentifiers.cryptlib_algorithm_blowfish_CBC, "BLOWFISH")
    }

}