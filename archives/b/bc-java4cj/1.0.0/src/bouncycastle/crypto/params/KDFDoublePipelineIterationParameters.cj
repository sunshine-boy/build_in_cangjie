// KDFDoublePipelineIterationParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.KDFDoublePipelineIterationParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::DerivationParameters
use bouncycastle::util::Arrays

class KDFDoublePipelineIterationParameters {

    static public func createWithCounter(ki: Array<Int8>, fixedInputData: Array<Int8>, r: Int64): KDFDoublePipelineIterationParameters {
    return KDFDoublePipelineIterationParameters(ki, fixedInputData, r, true)
    }

    static public func createWithoutCounter(ki: Array<Int8>, fixedInputData: Array<Int8>): KDFDoublePipelineIterationParameters {
    return KDFDoublePipelineIterationParameters(ki, fixedInputData, UNUSED_R, false)
    }

    public func getKI(): Array<Int8> {
    return ki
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