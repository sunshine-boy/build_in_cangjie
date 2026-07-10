// ProtectedPart.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.ProtectedPart
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class ProtectedPart {

    static public func getInstance(o: Any): ProtectedPart {
    if (o instanceof ProtectedPart)        {
            return (ProtectedPart) {
        o
    }
    if (o != null)        {
            return new ProtectedPart(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getHeader(): PKIHeader {
    return header
    }

    public func getBody(): PKIBody {
    return body
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(header, body)
    }

}