// KDFCounterParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.KDFCounterParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::DerivationParameters
use bouncycastle::util::Arrays

class KDFCounterParameters {

    public func getKI(): Array<Int8> {
    return ki
    }

    public func getFixedInputData(): Array<Int8> {
    //Retained for backwards compatibility
    tibility        return Arrays.clone(fixedInputDataCounterSuffix)
    }

    public func getFixedInputDataCounterPrefix(): Array<Int8> {
    return Arrays.clone(fixedInputDataCounterPrefix)
    }

    public func getFixedInputDataCounterSuffix(): Array<Int8> {
    return Arrays.clone(fixedInputDataCounterSuffix)
    }

    public func getR(): Int64 {
    return r
    }

}