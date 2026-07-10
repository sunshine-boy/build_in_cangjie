// IES.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.IES
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider

class IES {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("AlgorithmParameters.IES", PREFIX + "AlgorithmParametersSpi")
    provider.addAlgorithm("AlgorithmParameters.ECIES", PREFIX + "AlgorithmParametersSpi")
    }

}