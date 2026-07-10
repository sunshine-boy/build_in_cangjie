// ChaCha.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.ChaCha
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::ChaCha7539Engine
use bouncycastle::crypto::engines::ChaChaEngine
use bouncycastle::crypto::modes::ChaCha20Poly1305
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseStreamCipher
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class ChaCha {

    public func engineToString(): String {
    return "ChaCha7539 IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.CHACHA", PREFIX + "$Base")
    provider.addAlgorithm("KeyGenerator.CHACHA", PREFIX + "$KeyGen")
    provider.addAlgorithm("Cipher.CHACHA7539", PREFIX + "$Base7539")
    provider.addAlgorithm("KeyGenerator.CHACHA7539", PREFIX + "$KeyGen7539")
    provider.addAlgorithm("AlgorithmParameters.CHACHA7539", PREFIX + "$AlgParams")
    provider.addAlgorithm("Alg.Alias.Cipher.CHACHA20", "CHACHA7539")
    provider.addAlgorithm("Alg.Alias.KeyGenerator.CHACHA20", "CHACHA7539")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.CHACHA20", "CHACHA7539")
    provider.addAlgorithm("Alg.Alias.KeyGenerator.CHACHA20-POLY1305", "CHACHA7539")
    provider.addAlgorithm("Alg.Alias.KeyGenerator." + PKCSObjectIdentifiers.id_alg_AEADChaCha20Poly1305, "CHACHA7539")
    provider.addAlgorithm("Cipher.CHACHA20-POLY1305", PREFIX + "$BaseCC20P1305")
    provider.addAlgorithm("AlgorithmParameters.CHACHA20-POLY1305", PREFIX + "$AlgParamsCC1305")
    provider.addAlgorithm("Alg.Alias.Cipher." + PKCSObjectIdentifiers.id_alg_AEADChaCha20Poly1305, "CHACHA20-POLY1305")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + PKCSObjectIdentifiers.id_alg_AEADChaCha20Poly1305, "CHACHA20-POLY1305")
    provider.addAlgorithm("Alg.Alias.Cipher.OID." + PKCSObjectIdentifiers.id_alg_AEADChaCha20Poly1305, "CHACHA20-POLY1305")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.OID." + PKCSObjectIdentifiers.id_alg_AEADChaCha20Poly1305, "CHACHA20-POLY1305")
    }

}