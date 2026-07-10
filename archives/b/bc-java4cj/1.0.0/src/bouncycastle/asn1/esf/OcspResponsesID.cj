// OcspResponsesID.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.OcspResponsesID
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class OcspResponsesID {

    static public func getInstance(obj: Any): OcspResponsesID {
    if (obj instanceof OcspResponsesID)        {
            return (OcspResponsesID) {
        obj
    }
    else if (obj != null)        {
            return new OcspResponsesID(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getOcspIdentifier(): OcspIdentifier {
    return this.ocspIdentifier
    }

    public func getOcspRepHash(): OtherHash {
    return this.ocspRepHash
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(this.ocspIdentifier)
    if (null != this.ocspRepHash)        {
            v.add(this.ocspRepHash) {
    }
    return DERSequence(v)
    }

}