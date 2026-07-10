// PrivateKeyUsagePeriod.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.PrivateKeyUsagePeriod
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use std::collection

class PrivateKeyUsagePeriod {

    static public func getInstance(obj: Any): PrivateKeyUsagePeriod {
    if (obj instanceof PrivateKeyUsagePeriod)        {
            return (PrivateKeyUsagePeriod) {
        obj
    }
    if (obj != null)        {
            return new PrivateKeyUsagePeriod(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getNotBefore(): ASN1GeneralizedTime {
    return _notBefore
    }

    public func getNotAfter(): ASN1GeneralizedTime {
    return _notAfter
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (_notBefore != null)        {
            v.append(new DERTaggedObject(false, 0, _notBefore)) {
    }
    if (_notAfter != null)        {
            v.append(new DERTaggedObject(false, 1, _notAfter)) {
    }
    return DERSequence(v)
    }

}