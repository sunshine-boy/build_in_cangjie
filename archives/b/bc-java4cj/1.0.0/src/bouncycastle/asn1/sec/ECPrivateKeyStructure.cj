// ECPrivateKeyStructure.cj — 自动翻译
// 源: org.bouncycastle.asn1.sec.ECPrivateKeyStructure
// 模块: bouncycastle::asn1::sec

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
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
use bouncycastle::util::BigIntegers
use std::collection
use std::math

class ECPrivateKeyStructure {

    public func getKey(): BigInt {
    let octs: ASN1OctetString = (seq.getObjectAt(1) as ASN1OctetString)
    return BigInt(1, octs.getOctets())
    }

    public func getPublicKey(): ASN1BitString {
    return (getObjectInTag(1) as ASN1BitString)
    }

    public func getParameters(): ASN1Primitive {
    return getObjectInTag(0)
    }

    public func getObjectInTag(tagNo: Int64): ASN1Primitive {
    let e: Enumeration = seq.getObjects()
    while (e.hasMoreElements())        {
            ASN1Encodable obj = (ASN1Encodable)e.nextElement();

            if (obj instanceof ASN1TaggedObject)
            {
                ASN1TaggedObject tag = (ASN1TaggedObject)obj;
                if (tag.getTagNo() == tagNo)
                {
                    return (ASN1Primitive)((ASN1Encodable)tag.getExplicitBaseObject()).toASN1Primitive() {
        }
            }
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return seq
    }

}