// HashedData.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.HashedData
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::util::Arrays

class HashedData {

    static public func sha256HashedData(sha256HashedData: ASN1OctetString): HashedData {
    return HashedData(HashedData.sha256HashedData,sha256HashedData)
    }

    static public func sha384HashedData(sha384HashedData: ASN1OctetString): HashedData {
    return HashedData(HashedData.sha384HashedData,sha384HashedData)
    }

    static public func reserved(reserved: ASN1OctetString): HashedData {
    return HashedData(HashedData.reserved,reserved)
    }

    static public func getInstance(o: Any): HashedData {
    if (o instanceof HashedData)        {
            return (HashedData) {
        o
    }
    if (o != null)        {
            return new HashedData(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getHashedData(): ASN1Encodable {
    return hashedData
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, hashedData)
    }

}