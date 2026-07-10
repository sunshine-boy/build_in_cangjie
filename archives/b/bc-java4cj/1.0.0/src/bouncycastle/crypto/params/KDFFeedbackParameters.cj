// KDFFeedbackParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.KDFFeedbackParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::DerivationParameters
use bouncycastle::util::Arrays

class KDFFeedbackParameters {

    static public func createWithCounter(ki: Array<Int8>, iv: Array<final byte>, fixedInputData: Array<Int8>, r: Int64): KDFFeedbackParameters {
    if (r != 8 && r != 16 && r != 24 && r != 32)        {
            throw new IllegalArgumentException("Length of counter should be 8, 16, 24 or 32") {
    }
    return KDFFeedbackParameters(ki, iv, fixedInputData, r, true)
    }

    static public func createWithoutCounter(ki: Array<Int8>, iv: Array<final byte>, fixedInputData: Array<Int8>): KDFFeedbackParameters {
    return KDFFeedbackParameters(ki, iv, fixedInputData, UNUSED_R, false)
    }

    public func getKI(): Array<Int8> {
    return ki
    }

    public func getIV(): Array<Int8> {
    return iv
    }

    public func useCounter(): Bool {
    return useCounter
    }

    public func getR(): Int64 {
    return r
    }

    public func getFixedInputData(): Array<Int8> {
    return Arrays.clone(fixedInputData)
    }

}