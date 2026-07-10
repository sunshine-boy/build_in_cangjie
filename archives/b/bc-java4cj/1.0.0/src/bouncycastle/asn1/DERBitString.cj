// DERBitString.cj — 自动翻译
// 源: org.bouncycastle.asn1.DERBitString
// 模块: bouncycastle::asn1

use std::io

class DERBitString {

    static public func convert(bitString: ASN1BitString): DERBitString {
    return (bitString.toDERObject() as DERBitString)
    }

}