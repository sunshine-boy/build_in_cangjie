// LegacyBitsOfSecurityConstraint.cj — 自动翻译
// 源: org.bouncycastle.crypto.constraints.LegacyBitsOfSecurityConstraint
// 模块: bouncycastle::crypto::constraints

use bouncycastle::crypto::CryptoServiceConstraintsException
use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use std::collection

class LegacyBitsOfSecurityConstraint {

    public func check(service: CryptoServiceProperties) {
    if (isException(service.getServiceName())) {
        return
    }
    let purpose: CryptoServicePurpose = service.getPurpose()
    // ALL is allowed as we assume verifying/encryption will be blocked later.
    ed later.        if (purpose.ordinal() == CryptoServicePurpose.ANY.ordinal()           || purpose.ordinal() == CryptoServicePurpose.VERIFYING.ordinal()           || purpose.ordinal() == CryptoServicePurpose.DECRYPTION.ordinal()           || purpose.ordinal() == CryptoServicePurpose.VERIFICATION.ordinal())       {
            if (service.bitsOfSecurity() < legacyRequiredBitsOfSecurity)
            {
                throw new CryptoServiceConstraintsException("service does not provide " + legacyRequiredBitsOfSecurity + " bits of security only " + service.bitsOfSecurity());
            }
            if (purpose != CryptoServicePurpose.ANY && LOG.isLoggable(Level.FINE))
            {
                LOG.fine("usage of legacy cryptography service for algorithm " + service.getServiceName());
            }
            return;
        }
    if (service.bitsOfSecurity() < requiredBitsOfSecurity)        {
            throw new CryptoServiceConstraintsException("service does not provide " + requiredBitsOfSecurity + " bits of security only " + service.bitsOfSecurity()) {
    }
    }

}