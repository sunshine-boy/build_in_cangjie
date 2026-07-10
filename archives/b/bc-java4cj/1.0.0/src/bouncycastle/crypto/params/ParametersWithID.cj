// ParametersWithID.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ParametersWithID
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters

class ParametersWithID {

    public func getID(): Array<Int8> {
    return id
    }

    public func getParameters(): CipherParameters {
    return parameters
    }

}