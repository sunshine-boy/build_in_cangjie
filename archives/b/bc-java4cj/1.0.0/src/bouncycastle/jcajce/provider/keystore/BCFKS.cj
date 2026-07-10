// BCFKS.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.keystore.BCFKS
// 模块: bouncycastle::jcajce::provider::keystore

use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider

class BCFKS {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyStore.BCFKS", PREFIX + "BcFKSKeyStoreSpi$Std")
    provider.addAlgorithm("KeyStore.BCFKS-DEF", PREFIX + "BcFKSKeyStoreSpi$Def")
    provider.addAlgorithm("KeyStore.FIPS", PREFIX + "BcFKSKeyStoreSpi$StdCompat")
    provider.addAlgorithm("KeyStore.FIPS-DEF", PREFIX + "BcFKSKeyStoreSpi$DefCompat")
    provider.addAlgorithm("KeyStore.IBCFKS", PREFIX + "BcFKSKeyStoreSpi$StdShared")
    provider.addAlgorithm("KeyStore.IBCFKS-DEF", PREFIX + "BcFKSKeyStoreSpi$DefShared")
    provider.addAlgorithm("KeyStore.IFIPS", PREFIX + "BcFKSKeyStoreSpi$StdSharedCompat")
    provider.addAlgorithm("KeyStore.IFIPS-DEF", PREFIX + "BcFKSKeyStoreSpi$DefSharedCompat")
    }

}