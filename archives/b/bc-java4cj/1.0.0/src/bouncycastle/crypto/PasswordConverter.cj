// PasswordConverter.cj — 自动翻译
// 源: org.bouncycastle.crypto.PasswordConverter
// 模块: bouncycastle::crypto

class PasswordConverter {

    public func getType(): String {
    return "ASCII"
    }

    public func convert(password: Array<Rune>): Array<Int8> {
    return PBEParametersGenerator.PKCS5PasswordToBytes(password)
    }

}