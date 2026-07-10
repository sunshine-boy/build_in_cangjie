// EncodedKeySpec.cj — 自动翻译
// 源: java.security.spec.EncodedKeySpec
// 模块: java::security::spec

class EncodedKeySpec {

    public func getEncoded(): Array<Int8> {
    return (encodedKey.clone() as Array<Int8>)
    }

}