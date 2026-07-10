// RSAPublicKeyStructure.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.RSAPublicKeyStructure
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use std::collection
use std::math

class RSAPublicKeyStructure {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): RSAPublicKeyStructure {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getModulus(): BigInt {
    return modulus
    }

    public func getPublicExponent(): BigInt {
    return publicExponent
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Integer(getModulus()), new ASN1Integer(getPublicExponent()))
    }

}