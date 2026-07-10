// FPEParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.FPEParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::util::RadixConverter
use bouncycastle::util::Arrays

class FPEParameters {

    public func getKey(): KeyParameter {
    return key
    }

    public func getRadix(): Int64 {
    return radixConverter.getRadix()
    }

    public func getRadixConverter(): RadixConverter {
    return radixConverter
    }

    public func getTweak(): Array<Int8> {
    return Arrays.clone(tweak)
    }

    public func isUsingInverseFunction(): Bool {
    return useInverse
    }

}