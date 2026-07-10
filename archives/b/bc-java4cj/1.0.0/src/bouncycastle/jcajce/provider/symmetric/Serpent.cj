// Serpent.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.Serpent
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::SerpentEngine
use bouncycastle::crypto::engines::TnepresEngine
use bouncycastle::crypto::generators::Poly1305KeyGenerator
use bouncycastle::crypto::macs::GMac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::modes::CFBBlockCipher
use bouncycastle::crypto::modes::GCMBlockCipher
use bouncycastle::crypto::modes::OFBBlockCipher
use bouncycastle::internal::asn1::gnu::GNUObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BlockCipherProvider
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters

class Serpent {

    public func get(): BlockCipher {
    return SerpentEngine()
    }

    public func engineToString(): String {
    return "Serpent IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.Serpent", PREFIX + "$ECB")
    provider.addAlgorithm("KeyGenerator.Serpent", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameters.Serpent", PREFIX + "$AlgParams")
    provider.addAlgorithm("Cipher.Tnepres", PREFIX + "$TECB")
    provider.addAlgorithm("KeyGenerator.Tnepres", PREFIX + "$TKeyGen")
    provider.addAlgorithm("AlgorithmParameters.Tnepres", PREFIX + "$TAlgParams")
    provider.addAlgorithm("Cipher", GNUObjectIdentifiers.Serpent_128_ECB, PREFIX + "$ECB128")
    provider.addAlgorithm("Cipher", GNUObjectIdentifiers.Serpent_192_ECB, PREFIX + "$ECB192")
    provider.addAlgorithm("Cipher", GNUObjectIdentifiers.Serpent_256_ECB, PREFIX + "$ECB256")
    provider.addAlgorithm("Cipher", GNUObjectIdentifiers.Serpent_128_CBC, PREFIX + "$CBC128")
    provider.addAlgorithm("Cipher", GNUObjectIdentifiers.Serpent_192_CBC, PREFIX + "$CBC192")
    provider.addAlgorithm("Cipher", GNUObjectIdentifiers.Serpent_256_CBC, PREFIX + "$CBC256")
    provider.addAlgorithm("Cipher", GNUObjectIdentifiers.Serpent_128_CFB, PREFIX + "$CFB128")
    provider.addAlgorithm("Cipher", GNUObjectIdentifiers.Serpent_192_CFB, PREFIX + "$CFB192")
    provider.addAlgorithm("Cipher", GNUObjectIdentifiers.Serpent_256_CFB, PREFIX + "$CFB256")
    provider.addAlgorithm("Cipher", GNUObjectIdentifiers.Serpent_128_OFB, PREFIX + "$OFB128")
    provider.addAlgorithm("Cipher", GNUObjectIdentifiers.Serpent_192_OFB, PREFIX + "$OFB192")
    provider.addAlgorithm("Cipher", GNUObjectIdentifiers.Serpent_256_OFB, PREFIX + "$OFB256")
    addGMacAlgorithm(provider, "SERPENT", PREFIX + "$SerpentGMAC", PREFIX + "$KeyGen")
    addGMacAlgorithm(provider, "TNEPRES", PREFIX + "$TSerpentGMAC", PREFIX + "$TKeyGen")
    addPoly1305Algorithm(provider, "SERPENT", PREFIX + "$Poly1305", PREFIX + "$Poly1305KeyGen")
    }

}