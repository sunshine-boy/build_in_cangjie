// X509Attribute.cj — 自动翻译
// 源: org.bouncycastle.x509.X509Attribute
// 模块: bouncycastle::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::x509::Attribute

class in {

    public func getOID(): String {
    return attr.getAttrType().getId()
    }

    public func getValues(): Array<ASN1Encodable> {
    let s: ASN1Set = attr.getAttrValues()
    let values: Array<ASN1Encodable> = Array<ASN1Encodable>(s.size)
    var i = 0
    while (i != s.size) {
        values[i] = (ASN1Encodable)s.getObjectAt(i)
        i++
    }
    return values
    }

    public func toASN1Primitive(): ASN1Primitive {
    return attr.toASN1Primitive()
    }

}