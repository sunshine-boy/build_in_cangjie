// MLKEMPrivateKeySpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.MLKEMPrivateKeySpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use std::security

class MLKEMPrivateKeySpec {

    public func isSeed(): Bool {
    return isSeed
    }

    public func getParameterSpec(): MLKEMParameterSpec {
    return params
    }

    public func getSeed(): Array<Int8> {
    if (isSeed())        {
            return Arrays.clone(data) {
    }
    throw Error("KeySpec represents long form")
    }

    public func getPrivateData(): Array<Int8> {
    if (!isSeed())        {
            return Arrays.clone(data) {
    }
    throw Error("KeySpec represents seed")
    }

    public func getPublicData(): Array<Int8> {
    if (!isSeed())        {
            return Arrays.clone(publicData) {
    }
    throw Error("KeySpec represents long form")
    }

}