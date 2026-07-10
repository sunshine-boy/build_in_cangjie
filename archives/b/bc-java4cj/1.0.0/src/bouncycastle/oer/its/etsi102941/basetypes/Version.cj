// Version.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.basetypes.Version
// 模块: bouncycastle::oer::its::etsi102941::basetypes

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8
use std::math

class Version {

    public func getVersion(): BigInt {
    return version
    }

    static public func getInstance(o: Any): Version {
    if (o instanceof UINT8)        {
            return (Version) {
        o
    }
    if (o != null)        {
            return new Version(ASN1Integer.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ASN1Integer(version)
    }

}