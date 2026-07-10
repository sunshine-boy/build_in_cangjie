// DomainParameters.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.DomainParameters
// 模块: bouncycastle::asn1::x9

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use std::collection
use std::math

class DomainParameters {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): DomainParameters {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    static public func getNext(e: Enumeration): ASN1Encodable {
    return (if(e.hasMoreElements()) { (e.nextElement() as ASN1Encodable) } else { null })
    }

    public func getP(): BigInt {
    return this.p.getPositiveValue()
    }

    public func getG(): BigInt {
    return this.g.getPositiveValue()
    }

    public func getQ(): BigInt {
    return this.q.getPositiveValue()
    }

    public func getJ(): BigInt {
    if (this.j == null) {
        return null
    }
    return this.j.getPositiveValue()
    }

    public func getValidationParams(): ValidationParams {
    return this.validationParams
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(5)
    v.append(this.p)
    v.append(this.g)
    v.append(this.q)
    if (this.j != null)        {
            v.add(this.j) {
    }
    if (this.validationParams != null)        {
            v.add(this.validationParams) {
    }
    return DERSequence(v)
    }

}