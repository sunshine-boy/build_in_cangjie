// LoggingConstraint.cj — 自动翻译
// 源: org.bouncycastle.crypto.constraints.LoggingConstraint
// 模块: bouncycastle::crypto::constraints

use bouncycastle::crypto::CryptoServiceProperties
use std::collection

class LoggingConstraint {

    public func check(service: CryptoServiceProperties) {
    if (isException(service.getServiceName())) {
        return
    }
    if (LOG.isLoggable(Level.INFO))        {
            LOG.info("service " + service.getServiceName() + " referenced [" + service.getServiceName() + ", " + service.bitsOfSecurity() + ", " + service.getPurpose()) {
    }
    }

}