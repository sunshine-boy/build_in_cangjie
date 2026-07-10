// CRLStatus.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.CRLStatus
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::Time

class CRLStatus {

    static public func getInstance(o: Any): CRLStatus {
    if (o instanceof CRLStatus)        {
            return (CRLStatus) {
        o
    }
    else if (o != null)        {
            return new CRLStatus(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getSource(): CRLSource {
    return source
    }

    public func getThisUpdate(): Time {
    return thisUpdate
    }

    public func getTime(): Time {
    return thisUpdate
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(source)
    if (thisUpdate != null)        {
            v.add(thisUpdate) {
    }
    return DERSequence(v)
    }

}