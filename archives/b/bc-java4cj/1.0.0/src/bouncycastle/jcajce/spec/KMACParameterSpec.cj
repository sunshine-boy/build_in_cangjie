// KMACParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.KMACParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use std::security

class KMACParameterSpec {

    public func getMacSizeInBits(): Int64 {
    return macSizeInBits
    }

    public func getCustomizationString(): Array<Int8> {
    return Arrays.clone(customizationString)
    }

}