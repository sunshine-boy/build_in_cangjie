// PKCS12KeyWithParameters.cj — 自动翻译
// 源: org.bouncycastle.jcajce.PKCS12KeyWithParameters
// 模块: bouncycastle::jcajce

use bouncycastle::util::Arrays
use javax::crypto::interfaces::PBEKey

interface PKCS12KeyWithParameters {

    public func getSalt(): Array<Int8> {
    return salt
    }

    public func getIterationCount(): Int64 {
    return iterationCount
    }

}