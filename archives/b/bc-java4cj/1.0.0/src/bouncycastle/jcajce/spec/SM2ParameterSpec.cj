// SM2ParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.SM2ParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use std::security

class SM2ParameterSpec {

    public func getID(): Array<Int8> {
    return Arrays.clone(id)
    }

}