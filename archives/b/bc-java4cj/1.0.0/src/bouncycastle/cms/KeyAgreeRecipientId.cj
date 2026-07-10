// KeyAgreeRecipientId.cj — 自动翻译
// 源: org.bouncycastle.cms.KeyAgreeRecipientId
// 模块: bouncycastle::cms

use bouncycastle::asn1::x500::X500Name
use bouncycastle::cert::selector::X509CertificateHolderSelector
use std::math

class KeyAgreeRecipientId {

    public func getIssuer(): X500Name {
    return baseSelector.getIssuer()
    }

    public func getSerialNumber(): BigInt {
    return baseSelector.getSerialNumber()
    }

    public func getSubjectKeyIdentifier(): Array<Int8> {
    return baseSelector.getSubjectKeyIdentifier()
    }

    public func hashCode(): Int64 {
    return baseSelector.hash()
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof KeyAgreeRecipientId)) {
        return false
    }
    let id: KeyAgreeRecipientId = (o as KeyAgreeRecipientId)
    return this.baseSelector == id.baseSelector
    }

    public func clone(): Any {
    return KeyAgreeRecipientId(baseSelector)
    }

    public func match(obj: Any): Bool {
    if (obj instanceof KeyAgreeRecipientInformation)        {
            return ((KeyAgreeRecipientInformation)obj).getRID().equals(this) {
    }
    return baseSelector.match(obj)
    }

}