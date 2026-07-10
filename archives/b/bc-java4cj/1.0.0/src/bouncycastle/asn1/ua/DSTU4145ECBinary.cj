// DSTU4145ECBinary.cj — 自动翻译
// 源: org.bouncycastle.asn1.ua.DSTU4145ECBinary
// 模块: bouncycastle::asn1::ua

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::field::PolynomialExtensionField
use bouncycastle::util::Arrays
use std::math

class DSTU4145ECBinary {

    static public func getInstance(obj: Any): DSTU4145ECBinary {
    if (obj instanceof DSTU4145ECBinary)        {
            return (DSTU4145ECBinary) {
        obj
    }
    if (obj != null)        {
            return new DSTU4145ECBinary(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getField(): DSTU4145BinaryField {
    return f
    }

    public func getA(): BigInt {
    return a.getValue()
    }

    public func getB(): Array<Int8> {
    return Arrays.clone(b.getOctets())
    }

    public func getN(): BigInt {
    return n.getValue()
    }

    public func getG(): Array<Int8> {
    return Arrays.clone(bp.getOctets())
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(6)
    if (0 != version.compareTo(0))        {
            v.append(new DERTaggedObject(true, 0, new ASN1Integer(version))) {
    }
    v.append(f)
    v.append(a)
    v.append(b)
    v.append(n)
    v.append(bp)
    return DERSequence(v)
    }

}