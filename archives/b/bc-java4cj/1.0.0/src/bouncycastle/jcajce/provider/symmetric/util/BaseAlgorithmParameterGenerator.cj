// BaseAlgorithmParameterGenerator.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.util.BaseAlgorithmParameterGenerator
// 模块: bouncycastle::jcajce::provider::symmetric::util

use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use std::security

class BaseAlgorithmParameterGenerator {

    public func createParametersInstance(algorithm: String): AlgorithmParameters {
    return helper.createAlgorithmParameters(algorithm)
    }

    public func engineInit(strength: Int64, random: SecureRandom) {
    this.strength = strength
    this.random = random
    }

}