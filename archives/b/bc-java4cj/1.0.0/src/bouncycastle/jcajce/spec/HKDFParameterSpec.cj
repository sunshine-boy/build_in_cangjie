// HKDFParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.HKDFParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use std::security

class HKDFParameterSpec {

    public func getIKM(): Array<Int8> {
    return Arrays.clone(ikm)
    }

    public func skipExtract(): Bool {
    return false
    }

    public func getSalt(): Array<Int8> {
    return Arrays.clone(salt)
    }

    public func getInfo(): Array<Int8> {
    return Arrays.clone(info)
    }

    public func getOutputLength(): Int64 {
    return outputLength
    }

}