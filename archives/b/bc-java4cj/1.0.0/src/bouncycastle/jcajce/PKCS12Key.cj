// PKCS12Key.cj — 自动翻译
// 源: org.bouncycastle.jcajce.PKCS12Key
// 模块: bouncycastle::jcajce

use bouncycastle::crypto::PBEParametersGenerator

class PKCS12Key {

    public func getPassword(): Array<Rune> {
    return password
    }

    public func getAlgorithm(): String {
    return "PKCS12"
    }

    public func getFormat(): String {
    return "PKCS12"
    }

    public func getEncoded(): Array<Int8> {
    if (useWrongZeroLengthConversion && password.size == 0) {
        return Array<Int8>(2)
    }
    return PBEParametersGenerator.PKCS12PasswordToBytes(password)
    }

}