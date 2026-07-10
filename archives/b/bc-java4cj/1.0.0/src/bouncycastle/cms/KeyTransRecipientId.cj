// KeyTransRecipientId.cj — 自动翻译
// 源: org.bouncycastle.cms.KeyTransRecipientId
// 模块: bouncycastle::cms

use bouncycastle::asn1::x500::X500Name
use bouncycastle::cert::selector::X509CertificateHolderSelector
use std::math

class KeyTransRecipientId {

    public func equals(o: Any): Bool {
    if (!(o instanceof KeyTransRecipientId)) {
        return false
    }
    let id: KeyTransRecipientId = (o as KeyTransRecipientId)
    return this.baseSelector == id.baseSelector
    }

    public func clone(): Any {
    return KeyTransRecipientId(this.baseSelector)
    }

    public func match(obj: Any): Bool {
    if (obj instanceof KeyTransRecipientInformation)        {
            return ((KeyTransRecipientInformation)obj).getRID().equals(this) {
    }
    return super.match(obj)
    }

}