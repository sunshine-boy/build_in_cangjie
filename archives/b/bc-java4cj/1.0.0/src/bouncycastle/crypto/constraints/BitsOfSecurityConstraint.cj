// BitsOfSecurityConstraint.cj — 自动翻译
// 源: org.bouncycastle.crypto.constraints.BitsOfSecurityConstraint
// 模块: bouncycastle::crypto::constraints

use bouncycastle::crypto::CryptoServiceConstraintsException
use bouncycastle::crypto::CryptoServiceProperties
use std::collection

class BitsOfSecurityConstraint {

    public func check(service: CryptoServiceProperties) {
    if (isException(service.getServiceName())) {
        return
    }
    if (service.bitsOfSecurity() < requiredBitsOfSecurity)        {
            throw new CryptoServiceConstraintsException("service does not provide " + requiredBitsOfSecurity + " bits of security only " + service.bitsOfSecurity()) {
    }
    }

}