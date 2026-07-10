// GOST3412_2015.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.GOST3412_2015
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::GOST3412_2015Engine
use bouncycastle::crypto::macs::CMac
use bouncycastle::crypto::modes::G3413CBCBlockCipher
use bouncycastle::crypto::modes::G3413CFBBlockCipher
use bouncycastle::crypto::modes::G3413CTRBlockCipher
use bouncycastle::crypto::modes::G3413OFBBlockCipher
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class GOST3412_2015 {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.GOST3412-2015", PREFIX + "$ECB")
    provider.addAlgorithm("Cipher.GOST3412-2015/CFB", PREFIX + "$GCFB")
    provider.addAlgorithm("Cipher.GOST3412-2015/CFB8", PREFIX + "$GCFB8")
    provider.addAlgorithm("Cipher.GOST3412-2015/OFB", PREFIX + "$OFB")
    provider.addAlgorithm("Cipher.GOST3412-2015/CBC", PREFIX + "$CBC")
    provider.addAlgorithm("Cipher.GOST3412-2015/CTR", PREFIX + "$CTR")
    provider.addAlgorithm("KeyGenerator.GOST3412-2015", PREFIX + "$KeyGen")
    provider.addAlgorithm("Mac.GOST3412MAC", PREFIX + "$Mac")
    provider.addAlgorithm("Alg.Alias.Mac.GOST3412-2015", "GOST3412MAC")
    }

}