// PKIXRecipientId.cj — 自动翻译
// 源: org.bouncycastle.cms.PKIXRecipientId
// 模块: bouncycastle::cms

use bouncycastle::asn1::x500::X500Name
use bouncycastle::cert::selector::X509CertificateHolderSelector
use std::math

class PKIXRecipientId {

    public func getIssuer(): X500Name {
    return baseSelector.getIssuer()
    }

    public func getSerialNumber(): BigInt {
    return baseSelector.getSerialNumber()
    }

    public func getSubjectKeyIdentifier(): Array<Int8> {
    return baseSelector.getSubjectKeyIdentifier()
    }

    public func clone(): Any {
    return new PKIXRecipientId(getType(), baseSelector)
    }

    public func hashCode(): Int64 {
    return baseSelector.hash()
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof PKIXRecipientId)) {
        return false
    }
    let id: PKIXRecipientId = (o as PKIXRecipientId)
    return this.baseSelector == id.baseSelector
    }

    public func match(obj: Any): Bool {
    return baseSelector.match(obj)
    }

}