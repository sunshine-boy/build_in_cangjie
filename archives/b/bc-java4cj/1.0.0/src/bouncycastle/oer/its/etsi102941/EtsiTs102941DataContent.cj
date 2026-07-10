// EtsiTs102941DataContent.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.EtsiTs102941DataContent
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class EtsiTs102941DataContent {

    public func getChoice(): Int64 {
    return choice
    }

    public func getEtsiTs102941DataContent(): ASN1Encodable {
    return etsiTs102941DataContent
    }

    static public func getInstance(o: Any): EtsiTs102941DataContent {
    if (o instanceof EtsiTs102941DataContent)        {
            return (EtsiTs102941DataContent) {
        o
    }
    if (o != null)        {
            return new EtsiTs102941DataContent(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, etsiTs102941DataContent)
    }

}