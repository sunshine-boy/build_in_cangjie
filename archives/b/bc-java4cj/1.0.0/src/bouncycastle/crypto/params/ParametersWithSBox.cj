// ParametersWithSBox.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ParametersWithSBox
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters

class ParametersWithSBox {

    public func getSBox(): Array<Int8> {
    return sBox
    }

    public func getParameters(): CipherParameters {
    return parameters
    }

}