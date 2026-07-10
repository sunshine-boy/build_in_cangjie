// CAKeyUpdAnnContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.CAKeyUpdAnnContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class CAKeyUpdAnnContent {

    static public func getInstance(o: Any): CAKeyUpdAnnContent {
    if (o instanceof CAKeyUpdAnnContent)        {
            return (CAKeyUpdAnnContent) {
        o
    }
    if (o != null)        {
            return new CAKeyUpdAnnContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getOldWithNew(): CMPCertificate {
    return oldWithNew
    }

    public func getNewWithOld(): CMPCertificate {
    return newWithOld
    }

    public func getNewWithNew(): CMPCertificate {
    return newWithNew
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(oldWithNew)
    v.append(newWithOld)
    v.append(newWithNew)
    return DERSequence(v)
    }

}