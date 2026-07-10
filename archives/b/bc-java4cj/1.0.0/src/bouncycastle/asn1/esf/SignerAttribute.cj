// SignerAttribute.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.SignerAttribute
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::Attribute
use bouncycastle::asn1::x509::AttributeCertificate
use std::collection

class SignerAttribute {

    static public func getInstance(o: Any): SignerAttribute {
    if (o instanceof SignerAttribute)        {
            return (SignerAttribute) {
        o
    }
    else if (o != null)        {
            return new SignerAttribute(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getValues(): Array<Any> {
    let rv: Array<Any> = Array<Any>(values.size)
    Array::copyOf(values,  rv.size)
    return rv
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(values.size)
    var i = 0
    while (i != values.size) {
        if (values[i] instanceof Attribute[])            {
                v.append(new DERTaggedObject(0, new DERSequence((Attribute[])values[i]))) {
        }
        else            {
                v.append(new DERTaggedObject(1, (AttributeCertificate)values[i]));
            }
        i++
    }
    return DERSequence(v)
    }

}