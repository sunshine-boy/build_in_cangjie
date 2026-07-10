// MonetaryValue.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.qualified.MonetaryValue
// 模块: bouncycastle::asn1::x509::qualified

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection
use std::math

class MonetaryValue {

    static public func getInstance(obj: Any): MonetaryValue {
    if (obj instanceof MonetaryValue)        {
            return (MonetaryValue) {
        obj
    }
    if (obj != null)        {
            return new MonetaryValue(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getCurrency(): Iso4217CurrencyCode {
    return currency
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