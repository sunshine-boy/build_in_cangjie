// RSAPrivateKeyStructure.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.RSAPrivateKeyStructure
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use std::collection
use std::math

class RSAPrivateKeyStructure {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): RSAPrivateKeyStructure {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getVersion(): Int64 {
    return version
    }

    public func getModulus(): BigInt {
    return modulus
    }

    public func getPublicExponent(): BigInt {
    return publicExponent
    }

    public func getPrivateExponent(): BigInt {
    return privateExponent
    }

    public func getPrime1(): BigInt {
    return prime1
    }

    public func getPrime2(): BigInt {
    return prime2
    }

    public func getExponent1(): BigInt {
    return exponent1
    }

    public func getExponent2(): BigInt {
    return exponent2
    }

    public func getCoefficient(): BigInt {
    return coefficient
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(10)
    v.append(version)
    // version
    v.append(new ASN1Integer(getModulus()))
    v.append(new ASN1Integer(getPublicExponent()))
    v.append(new ASN1Integer(getPrivateExponent()))
    v.append(new ASN1Integer(getPrime1()))
    v.append(new ASN1Integer(getPrime2()))
    v.append(new ASN1Integer(getExponent1()))
    v.append(new ASN1Integer(getExponent2()))
    v.append(new ASN1Integer(getCoefficient()))
    if (otherPrimeInfos != null)        {
            v.add(otherPrimeInfos) {
    }
    return DERSequence(v)
    }

}