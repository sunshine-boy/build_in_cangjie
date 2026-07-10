// CertificateFormat.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.basetypes.CertificateFormat
// 模块: bouncycastle::oer::its::etsi102941::basetypes

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::util::BigIntegers
use std::math

class CertificateFormat {

    public func getFormat(): Int64 {
    return format
    }

    static public func getInstance(o: Any): CertificateFormat {
    if (o instanceof CertificateFormat)        {
            return (CertificateFormat) {
        o
    }
    if (o != null)        {
            return new CertificateFormat(ASN1Integer.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return format
    }

}