// BaseAlgorithmParameterGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.BaseAlgorithmParameterGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use std::security

class BaseAlgorithmParameterGeneratorSpi {

    public func createParametersInstance(algorithm: String): AlgorithmParameters {
    return helper.createAlgorithmParameters(algorithm)
    }

}