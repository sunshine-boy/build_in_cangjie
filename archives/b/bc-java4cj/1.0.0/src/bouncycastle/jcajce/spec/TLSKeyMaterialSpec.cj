// TLSKeyMaterialSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.TLSKeyMaterialSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use std::security

class for {

    public func getLabel(): String {
    return label
    }

    public func getLength(): Int64 {
    return length
    }

    public func getSecret(): Array<Int8> {
    return Arrays.clone(secret)
    }

    public func getSeed(): Array<Int8> {
    return Arrays.clone(seed)
    }

}