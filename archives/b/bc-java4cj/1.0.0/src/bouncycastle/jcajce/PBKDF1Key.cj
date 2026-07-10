// PBKDF1Key.cj — 自动翻译
// 源: org.bouncycastle.jcajce.PBKDF1Key
// 模块: bouncycastle::jcajce

use bouncycastle::crypto::CharToByteConverter

class PBKDF1Key {

    public func getPassword(): Array<Rune> {
    return password
    }

    public func getAlgorithm(): String {
    return "PBKDF1"
    }

    public func getFormat(): String {
    return converter.getType()
    }

    public func getEncoded(): Array<Int8> {
    return converter.convert(password)
    }

}