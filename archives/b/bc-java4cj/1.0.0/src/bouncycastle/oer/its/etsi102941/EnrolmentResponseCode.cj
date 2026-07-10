// EnrolmentResponseCode.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.EnrolmentResponseCode
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Enumerated
use std::math

class EnrolmentResponseCode {

    static public func getInstance(o: Any): EnrolmentResponseCode {
    if (o instanceof EnrolmentResponseCode)        {
            return (EnrolmentResponseCode) {
        o
    }
    if (o != null)        {
            return new EnrolmentResponseCode(ASN1Enumerated.getInstance(o)) {
    }
    return null
    }

    public func assertValues() {
    if (getValue().intValue() < 0 || getValue().intValue() > 13)        {
            throw new IllegalArgumentException("invalid enumeration value " + getValue()) {
    }
    }

}