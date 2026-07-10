// UserKeyingMaterialSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.UserKeyingMaterialSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use std::security

class UserKeyingMaterialSpec {

    public func getUserKeyingMaterial(): Array<Int8> {
    return Arrays.clone(userKeyingMaterial)
    }

    public func getSalt(): Array<Int8> {
    return Arrays.clone(salt)
    }

}