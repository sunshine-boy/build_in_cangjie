// CertificateId.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.CertificateId
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::oer::its::ieee1609dot2::basetypes::Hostname

class CertificateId {

    static public func linkageData(linkageData: LinkageData): CertificateId {
    return CertificateId(CertificateId.linkageData, linkageData)
    }

    static public func name(hostname: Hostname): CertificateId {
    return CertificateId(CertificateId.name, hostname)
    }

    static public func binaryId(stream: ASN1OctetString): CertificateId {
    return CertificateId(CertificateId.binaryId, stream)
    }

    static public func none(): CertificateId {
    return CertificateId(CertificateId.none, DERNull.INSTANCE)
    }

    static public func getInstance(o: Any): CertificateId {
    if (o instanceof CertificateId)        {
            return (CertificateId) {
        o
    }
    if (o != null)        {
            return new CertificateId(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERTaggedObject(choice, certificateId).toASN1Primitive()
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getCertificateId(): ASN1Encodable {
    return certificateId
    }

}