// CompositeAlgorithmSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.CompositeAlgorithmSpec
// 模块: bouncycastle::jcajce::spec

use std::collection
use std::security

class CompositeAlgorithmSpec {

    public func add(algorithmName: String): Builder {
    return add(algorithmName, null)
    }

    public func build(): CompositeAlgorithmSpec {
    if (algorithmNames.size == 0)            {
                throw new IllegalStateException("cannot call build with no algorithm names added") {
    }
    return CompositeAlgorithmSpec(this)
    }

    public func getAlgorithmNames(): String {
    return algorithmNames
    }

    public func getParameterSpecs(): AlgorithmParameterSpec {
    return parameterSpecs
    }

}