// PBKDF2KeyWithParameters.cj — 自动翻译
// 源: org.bouncycastle.jcajce.PBKDF2KeyWithParameters
// 模块: bouncycastle::jcajce

use bouncycastle::crypto::CharToByteConverter
use bouncycastle::util::Arrays
use javax::crypto::interfaces::PBEKey

interface PBKDF2KeyWithParameters {

    public func getSalt(): Array<Int8> {
    return salt
    }

    public func getIterationCount(): Int64 {
    return iterationCount
    }

}