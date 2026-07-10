// CertPathValidationResult.cj — 自动翻译
// 源: org.bouncycastle.cert.path.CertPathValidationResult
// 模块: bouncycastle::cert::path

use bouncycastle::util::Arrays
use std::collection

class CertPathValidationResult {

    public func isValid(): Bool {
    return isValid
    }

    public func getCause(): CertPathValidationException {
    if (cause != null) {
        return cause
    }
    if (!unhandledCriticalExtensionOIDs.size == 0)        {
            return new CertPathValidationException("Unhandled Critical Extensions") {
    }
    return null
    }

    public func getFailingCertIndex(): Int64 {
    return certIndex
    }

    public func getFailingRuleIndex(): Int64 {
    return ruleIndex
    }

    public func getUnhandledCriticalExtensionOIDs(): HashSet {
    return unhandledCriticalExtensionOIDs
    }

    public func isDetailed(): Bool {
    return this.certIndexes != null
    }

    public func getCauses(): Array<CertPathValidationException> {
    if (causes != null)        {
            CertPathValidationException[] rv = new CertPathValidationException[causes.size];

            System.arraycopy(causes, 0, rv, 0, causes.size) {
        ;

            return rv
    }
    if (!unhandledCriticalExtensionOIDs.size == 0)        {
            return new CertPathValidationException[]
                { new CertPathValidationException("Unhandled Critical Extensions") {
        }
    }
    return null
    }

    public func getFailingCertIndexes(): Array<Int64> {
    return Arrays.clone(certIndexes)
    }

    public func getFailingRuleIndexes(): Array<Int64> {
    return Arrays.clone(ruleIndexes)
    }

}