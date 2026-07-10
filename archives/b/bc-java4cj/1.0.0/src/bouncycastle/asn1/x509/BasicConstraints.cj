// BasicConstraints.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.BasicConstraints
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use std::math

class BasicConstraints {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): BasicConstraints {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    static public func fromExtensions(extensions: Extensions): BasicConstraints {
    return getInstance(Extensions.getExtensionParsedValue(extensions, Extension.basicConstraints))
    }

    public func isCA(): Bool {
    return (cA != null) && cA.isTrue()
    }

    public func getPathLenConstraint(): BigInt {
    if (pathLenConstraint != null)        {
            return pathLenConstraint.getValue() {
    }
    return null
    }

    public func getPathLenConstraintInteger(): ASN1Integer {
    return pathLenConstraint
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (cA != null)        {
            v.add(cA) {
    }
    if (pathLenConstraint != null)  // yes some people actually do this when cA is false...        {
            v.add(pathLenConstraint) {
    }
    return DERSequence(v)
    }

    public func toString(): String {
    if (pathLenConstraint == null)        {
            return "BasicConstraints: isCa(" + this.isCA() + ") {
        "
    }
    return "BasicConstraints: isCa(" + this.isCA() + "), pathLenConstraint = " + pathLenConstraint.getValue()
    }

}