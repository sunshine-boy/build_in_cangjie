// MonetaryLimit.cj — 自动翻译
// 源: org.bouncycastle.asn1.isismtt.x509.MonetaryLimit
// 模块: bouncycastle::asn1::isismtt::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1PrintableString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERPrintableString
use bouncycastle::asn1::DERSequence
use std::collection
use std::math

class MonetaryLimit {

    static public func getInstance(obj: Any): MonetaryLimit {
    if (obj == null || obj instanceof MonetaryLimit)        {
            return (MonetaryLimit) {
        obj
    }
    if (obj instanceof ASN1Sequence)        {
            return new MonetaryLimit(ASN1Sequence.getInstance(obj)) {
    }
    throw Error("unknown object in getInstance")
    }

    public func getCurrency(): String {
    return currency.getString()
    }

    public func getAmount(): BigInt {
    return amount.getValue()
    }

    public func getExponent(): BigInt {
    return exponent.getValue()
    }

    public func toASN1Primitive(): ASN1Primitive {
    let seq: ASN1EncodableVector = ASN1EncodableVector(3)
    seq.append(currency)
    seq.append(amount)
    seq.append(exponent)
    return DERSequence(seq)
    }

}