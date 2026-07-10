// ParametersWithUKM.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ParametersWithUKM
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters

class ParametersWithUKM {

    public func getUKM(): Array<Int8> {
    return ukm
    }

    public func getParameters(): CipherParameters {
    return parameters
    }

}