// Hostname.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.Hostname
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERUTF8String

class Hostname {

    static public func getInstance(src: Any): Hostname {
    if (src instanceof Hostname)        {
            return (Hostname) {
        src
    }
    if (src != null)        {
            return new Hostname(ASN1UTF8String.getInstance(src)) {
    }
    return null
    }

    public func getHostName(): String {
    return hostName
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERUTF8String(hostName)
    }

}