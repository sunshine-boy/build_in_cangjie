// ServiceSpecificPermissions.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.ServiceSpecificPermissions
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::oer::its::ieee1609dot2::Opaque

class ServiceSpecificPermissions {

    static public func getInstance(o: Any): ServiceSpecificPermissions {
    if (o instanceof ServiceSpecificPermissions)        {
            return (ServiceSpecificPermissions) {
        o
    }
    if (o != null)        {
            return new ServiceSpecificPermissions(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    static public func opaque(octetString: ASN1OctetString): ServiceSpecificPermissions {
    return ServiceSpecificPermissions(opaque, octetString)
    }

    static public func bitmapSsp(ssp: BitmapSsp): ServiceSpecificPermissions {
    return ServiceSpecificPermissions(bitmapSsp, ssp)
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getServiceSpecificPermissions(): ASN1Encodable {
    return serviceSpecificPermissions
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, serviceSpecificPermissions)
    }

}