// JceGenericKey.cj — 自动翻译
// 源: org.bouncycastle.operator.jcajce.JceGenericKey
// 模块: bouncycastle::operator::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::GenericKey
use std::security

class JceGenericKey {

    static public func getRepresentation(key: Key): Any {
    let keyBytes: Array<Int8> = key.getEncoded()
    if (keyBytes != null) {
        return keyBytes
    }
    return key
    }

}