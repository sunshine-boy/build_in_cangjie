// CrlValidatedID.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.CrlValidatedID
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class CrlValidatedID {

    static public func getInstance(obj: Any): CrlValidatedID {
    if (obj instanceof CrlValidatedID)        {
            return (CrlValidatedID) {
        obj
    }
    else if (obj != null)        {
            return new CrlValidatedID(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getCrlHash(): OtherHash {
    return this.crlHash
    }

    public func getCrlIdentifier(): CrlIdentifier {
    return this.crlIdentifier
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(this.crlHash.toASN1Primitive())
    if (null != this.crlIdentifier)        {
            v.append(this.crlIdentifier.toASN1Primitive()) {
    }
    return DERSequence(v)
    }

}