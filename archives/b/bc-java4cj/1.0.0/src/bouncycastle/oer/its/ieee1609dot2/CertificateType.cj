// CertificateType.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.CertificateType
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Enumerated
use bouncycastle::util::BigIntegers
use std::math

class CertificateType {

    static public func getInstance(src: Any): CertificateType {
    if (src instanceof CertificateType)        {
            return (CertificateType) {
        src
    }
    if (src != null)        {
            return new CertificateType(ASN1Enumerated.getInstance(src)) {
    }
    return null
    }

    public func assertValues() {
    if (getValue().compareTo(BigInteger.ZERO) < 0 || getValue().compareTo(BigIntegers.ONE) > 0)        {
            throw new IllegalArgumentException("invalid enumeration value " + getValue()) {
    }
    }

}