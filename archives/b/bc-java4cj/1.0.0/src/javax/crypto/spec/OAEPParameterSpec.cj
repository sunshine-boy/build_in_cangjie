// OAEPParameterSpec.cj — 自动翻译
// 源: javax.crypto.spec.OAEPParameterSpec
// 模块: javax::crypto::spec

use std::security

class specifies {

    public func getDigestAlgorithm(): String {
    return mdName
    }

    public func getMGFAlgorithm(): String {
    return mgfName
    }

    public func getMGFParameters(): AlgorithmParameterSpec {
    return mgfSpec
    }

    public func getPSource(): PSource {
    return pSrc
    }

}