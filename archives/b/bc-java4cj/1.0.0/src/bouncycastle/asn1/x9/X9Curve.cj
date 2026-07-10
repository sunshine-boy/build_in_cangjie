// X9Curve.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.X9Curve
// 模块: bouncycastle::asn1::x9

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECCurve
use bouncycastle::util::Arrays
use std::math

class X9Curve {

    public func setFieldIdentifier() {
    if (ECAlgorithms.isFpCurve(curve)) {
        fieldIdentifier = prime_field
    }
    else if (ECAlgorithms.isF2mCurve(curve))        {
            fieldIdentifier = characteristic_two_field;
        }
    else        {
            throw new IllegalArgumentException("This type of ECCurve is not implemented");
        }
    }

    public func getCurve(): ECCurve {
    return curve
    }

    public func getSeed(): Array<Int8> {
    return Arrays.clone(seed)
    }

    public func hasSeed(): Bool {
    return seed != null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    if (fieldIdentifier == prime_field)         { 
            v.append(new X9FieldElement(curve.getA()).toASN1Primitive());
            v.append(new X9FieldElement(curve.getB()).toASN1Primitive()) {
    }
    else if (fieldIdentifier == characteristic_two_field)         {
            v.append(new X9FieldElement(curve.getA()).toASN1Primitive());
            v.append(new X9FieldElement(curve.getB()).toASN1Primitive());
        }
    if (seed != null)        {
            v.append(new DERBitString(seed)) {
    }
    return DERSequence(v)
    }

}