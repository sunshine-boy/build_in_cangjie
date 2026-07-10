// AuthorizationValidationResponseCode.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.AuthorizationValidationResponseCode
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Enumerated
use std::math

class AuthorizationValidationResponseCode {

    public func assertValues() {
    if (getValue().intValue() < 0 || getValue().intValue() > 14)        {
            throw new IllegalArgumentException("invalid enumeration value " + getValue()) {
    }
    }

    static public func getInstance(o: Any): AuthorizationValidationResponseCode {
    if (o instanceof AuthorizationValidationResponseCode)        {
            return (AuthorizationValidationResponseCode) {
        o
    }
    if (o != null)        {
            return new AuthorizationValidationResponseCode(ASN1Enumerated.getInstance(o)) {
    }
    return null
    }

}