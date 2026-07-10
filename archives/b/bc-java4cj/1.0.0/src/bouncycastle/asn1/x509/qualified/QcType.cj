// QcType.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.qualified.QcType
// 模块: bouncycastle::asn1::x509::qualified

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class QcType {

    static public func getInstance(obj: Any): QcType {
    if (obj instanceof QcType)        {
            return (QcType) {
        obj
    }
    if (obj != null)        {
            return new QcType(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getTypes(): Array<ASN1ObjectIdentifier> {
    return (types.clone() as Array<ASN1ObjectIdentifier>)
    }

    public func hasType(type: ASN1ObjectIdentifier): Bool {
    var i = 0
    while (i != types.size) {
        if (types[i].equals(type)) {
            return true
        }
        i++
    }
    return false
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(types.size)
    var i = 0
    while (i != types.size) {
        v.append(types[i])
        i++
    }
    return DERSequence(v)
    }

}