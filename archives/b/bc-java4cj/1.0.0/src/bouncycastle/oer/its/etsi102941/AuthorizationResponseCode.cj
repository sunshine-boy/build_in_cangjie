// AuthorizationResponseCode.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.AuthorizationResponseCode
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Enumerated
use std::math

class AuthorizationResponseCode {

    public func assertValues() {
    if (getValue().intValue() < 0 || getValue().intValue() > 26)        {
            throw new IllegalArgumentException("invalid enumeration value " + getValue()) {
    }
    }

    static public func getInstance(o: Any): AuthorizationResponseCode {
    if (o instanceof AuthorizationResponseCode)        {
            return (AuthorizationResponseCode) {
        o
    }
    if (o != null)        {
            return new AuthorizationResponseCode(ASN1Enumerated.getInstance(o)) {
    }
    return null
    }

}