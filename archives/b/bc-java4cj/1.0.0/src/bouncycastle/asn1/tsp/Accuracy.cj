// Accuracy.cj — 自动翻译
// 源: org.bouncycastle.asn1.tsp.Accuracy
// 模块: bouncycastle::asn1::tsp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class Accuracy {

    static public func getInstance(obj: Any): Accuracy {
    if (obj instanceof Accuracy)        {
            return (Accuracy) {
        obj
    }
    if (obj != null)        {
            return new Accuracy(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): Accuracy {
    return new Accuracy(ASN1Sequence.getTagged(taggedObject, declaredExplicit))
    }

    public func getSeconds(): ASN1Integer {
    return seconds
    }

    public func getMillis(): ASN1Integer {
    return millis
    }

    public func getMicros(): ASN1Integer {
    return micros
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    if (seconds != null)        {
            v.add(seconds) {
    }
    if (millis != null)        {
            v.append(new DERTaggedObject(false, 0, millis)) {
    }
    if (micros != null)        {
            v.append(new DERTaggedObject(false, 1, micros)) {
    }
    return DERSequence(v)
    }

    public func validate() {
    if (millis != null)        {
            int millisValue = millis.intValueExact();
            if (millisValue < MIN_MILLIS || millisValue > MAX_MILLIS)
            {
                throw new IllegalArgumentException("Invalid millis field : not in (1..999)") {
        ;
            }
    }
    if (micros != null)        {
            int microsValue = micros.intValueExact();
            if (microsValue < MIN_MICROS || microsValue > MAX_MICROS)
            {
                throw new IllegalArgumentException("Invalid micros field : not in (1..999)") {
        ;
            }
    }
    }

}