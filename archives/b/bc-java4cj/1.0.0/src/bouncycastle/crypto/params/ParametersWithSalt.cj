// ParametersWithSalt.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ParametersWithSalt
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters

class ParametersWithSalt {

    public func getSalt(): Array<Int8> {
    return salt
    }

    public func getParameters(): CipherParameters {
    return parameters
    }

}