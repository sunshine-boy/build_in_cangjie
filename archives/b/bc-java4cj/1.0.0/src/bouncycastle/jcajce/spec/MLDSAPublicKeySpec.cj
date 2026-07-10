// MLDSAPublicKeySpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.MLDSAPublicKeySpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use std::security

class MLDSAPublicKeySpec {

    public func getParameterSpec(): MLDSAParameterSpec {
    return params
    }

    public func getPublicData(): Array<Int8> {
    return Arrays.clone(publicData)
    }

}