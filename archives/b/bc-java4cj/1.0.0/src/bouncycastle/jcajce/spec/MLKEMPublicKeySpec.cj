// MLKEMPublicKeySpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.MLKEMPublicKeySpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use std::security

class MLKEMPublicKeySpec {

    public func getParameterSpec(): MLKEMParameterSpec {
    return params
    }

    public func getPublicData(): Array<Int8> {
    return Arrays.clone(publicData)
    }

}