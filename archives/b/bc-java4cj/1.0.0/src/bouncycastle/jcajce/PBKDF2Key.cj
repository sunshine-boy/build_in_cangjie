// PBKDF2Key.cj — 自动翻译
// 源: org.bouncycastle.jcajce.PBKDF2Key
// 模块: bouncycastle::jcajce

use bouncycastle::crypto::CharToByteConverter
use bouncycastle::util::Arrays

class PBKDF2Key {

    public func getPassword(): Array<Rune> {
    return password
    }

    public func getAlgorithm(): String {
    return "PBKDF2"
    }

    public func getFormat(): String {
    return converter.getType()
    }

    public func getEncoded(): Array<Int8> {
    return converter.convert(password)
    }

}