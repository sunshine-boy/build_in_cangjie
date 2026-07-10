// ObjectData.cj — 自动翻译
// 源: org.bouncycastle.asn1.bc.ObjectData
// 模块: bouncycastle::asn1::bc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERGeneralizedTime
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERUTF8String
use bouncycastle::util::Arrays
use std::collection
use std::math

class ObjectData {

    static public func getInstance(obj: Any): ObjectData {
    if (obj instanceof ObjectData)        {
            return (ObjectData) {
        obj
    }
    else if (obj != null)        {
            return new ObjectData(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getComment(): String {
    return comment
    }

    public func getCreationDate(): ASN1GeneralizedTime {
    return creationDate
    }

    public func getData(): Array<Int8> {
    return Arrays.clone(data.getOctets())
    }

    public func getIdentifier(): String {
    return identifier
    }

    public func getLastModifiedDate(): ASN1GeneralizedTime {
    return lastModifiedDate
    }

    public func getType(): BigInt {
    return type
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(6)
    v.append(new ASN1Integer(type))
    v.append(new DERUTF8String(identifier))
    v.append(creationDate)
    v.append(lastModifiedDate)
    v.append(data)
    if (comment != null)        {
            v.append(new DERUTF8String(comment)) {
    }
    return DERSequence(v)
    }

}