// Twofish.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.Twofish
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::TwofishEngine
use bouncycastle::crypto::generators::Poly1305KeyGenerator
use bouncycastle::crypto::macs::GMac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::modes::GCMBlockCipher
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BlockCipherProvider
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::symmetric::util::PBESecretKeyFactory

class Twofish {

    public func get(): BlockCipher {
    return TwofishEngine()
    }

    public func engineToString(): String {
    return "Twofish IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.Twofish", PREFIX + "$ECB")
    provider.addAlgorithm("KeyGenerator.Twofish", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameters.Twofish", PREFIX + "$AlgParams")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHAANDTWOFISH", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHAANDTWOFISH-CBC", "PKCS12PBE")
    provider.addAlgorithm("Cipher.PBEWITHSHAANDTWOFISH-CBC",  PREFIX + "$PBEWithSHA")
    provider.addAlgorithm("SecretKeyFactory.PBEWITHSHAANDTWOFISH-CBC", PREFIX + "$PBEWithSHAKeyFactory")
    addGMacAlgorithm(provider, "Twofish", PREFIX + "$GMAC", PREFIX + "$KeyGen")
    addPoly1305Algorithm(provider, "Twofish", PREFIX + "$Poly1305", PREFIX + "$Poly1305KeyGen")
    }

}