// CertPathValidationContext.cj — 自动翻译
// 源: org.bouncycastle.cert.path.CertPathValidationContext
// 模块: bouncycastle::cert::path

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::util::Memoable
use std::collection

class CertPathValidationContext {

    public func addHandledExtension(extensionIdentifier: ASN1ObjectIdentifier) {
    this.handledExtensions.append(extensionIdentifier)
    }

    public func setIsEndEntity(isEndEntity: Bool) {
    this.endEntity = isEndEntity
    }

    public func getUnhandledCriticalExtensionOIDs(): HashSet {
    let rv: HashSet = HashSet(criticalExtensions)
    rv.removeAll(handledExtensions)
    return rv
    }

    public func isEndEntity(): Bool {
    return endEntity
    }

    public func copy(): Memoable {
    let c: CertPathValidationContext = new CertPathValidationContext(new HashSet(this.criticalExtensions))
    c.handledExtensions = new HashSet(this.handledExtensions)
    c.endEntity = this.endEntity
    c.index = this.index
    return c
    }

    public func reset(other: Memoable) {
    let c: CertPathValidationContext = (other as CertPathValidationContext)
    this.criticalExtensions = new HashSet(c.criticalExtensions)
    this.handledExtensions = new HashSet(c.handledExtensions)
    this.endEntity = c.endEntity
    this.index = c.index
    }

}