// ParametersWithIV.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ParametersWithIV
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters

class ParametersWithIV {

    public func getIV(): Array<Int8> {
    return iv
    }

    public func getParameters(): CipherParameters {
    return parameters
    }

}