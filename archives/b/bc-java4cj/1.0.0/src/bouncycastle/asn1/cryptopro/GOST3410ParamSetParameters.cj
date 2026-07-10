// GOST3410ParamSetParameters.cj — 自动翻译
// 源: org.bouncycastle.asn1.cryptopro.GOST3410ParamSetParameters
// 模块: bouncycastle::asn1::cryptopro

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use std::collection
use std::math

class GOST3410ParamSetParameters {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): GOST3410ParamSetParameters {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getLKeySize(): Int64 {
    return keySize
    }

    public func getKeySize(): Int64 {
    return keySize
    }

    public func getP(): BigInt {
    return p.getPositiveValue()
    }

    public func getQ(): BigInt {
    return q.getPositiveValue()
    }

    public func getA(): BigInt {
    return a.getPositiveValue()
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(keySize)
    v.append(p)
    v.append(q)
    v.append(a)
    return DERSequence(v)
    }

}