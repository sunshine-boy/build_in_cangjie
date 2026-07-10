// CrlIdentifier.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.CrlIdentifier
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1UTCTime
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x500::X500Name
use std::math

class CrlIdentifier {

    static public func getInstance(obj: Any): CrlIdentifier {
    if (obj instanceof CrlIdentifier)        {
            return (CrlIdentifier) {
        obj
    }
    else if (obj != null)        {
            return new CrlIdentifier(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getCrlIssuer(): X500Name {
    return this.crlIssuer
    }

    public func getCrlIssuedTime(): ASN1UTCTime {
    return this.crlIssuedTime
    }

    public func getCrlNumber(): BigInt {
    if (null == this.crlNumber) {
        return null
    }
    return this.crlNumber.getValue()
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(this.crlIssuer.toASN1Primitive())
    v.append(this.crlIssuedTime)
    if (null != this.crlNumber)        {
            v.add(this.crlNumber) {
    }
    return DERSequence(v)
    }

}