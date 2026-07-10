// PBKDF1KeyWithParameters.cj — 自动翻译
// 源: org.bouncycastle.jcajce.PBKDF1KeyWithParameters
// 模块: bouncycastle::jcajce

use bouncycastle::crypto::CharToByteConverter
use bouncycastle::util::Arrays
use javax::crypto::interfaces::PBEKey

interface PBKDF1KeyWithParameters {

    public func getSalt(): Array<Int8> {
    return salt
    }

    public func getIterationCount(): Int64 {
    return iterationCount
    }

}