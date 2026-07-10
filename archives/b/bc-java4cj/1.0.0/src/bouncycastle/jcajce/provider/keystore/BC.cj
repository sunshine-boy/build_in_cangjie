// BC.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.keystore.BC
// 模块: bouncycastle::jcajce::provider::keystore

use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::util::Properties

class BC {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyStore.BKS", PREFIX + "BcKeyStoreSpi$Std")
    if (Properties.isOverrideSet(Properties.BKS_ENABLE_V1))            {
                provider.addAlgorithm("KeyStore.BKS-V1", PREFIX + "BcKeyStoreSpi$Version1") {
    }
    provider.addAlgorithm("KeyStore.BouncyCastle", PREFIX + "BcKeyStoreSpi$BouncyCastleStore")
    provider.addAlgorithm("Alg.Alias.KeyStore.UBER", "BouncyCastle")
    provider.addAlgorithm("Alg.Alias.KeyStore.BOUNCYCASTLE", "BouncyCastle")
    provider.addAlgorithm("Alg.Alias.KeyStore.bouncycastle", "BouncyCastle")
    }

}