// FPEParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.FPEParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::crypto::util::RadixConverter
use bouncycastle::util::Arrays
use std::security

class FPEParameterSpec {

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