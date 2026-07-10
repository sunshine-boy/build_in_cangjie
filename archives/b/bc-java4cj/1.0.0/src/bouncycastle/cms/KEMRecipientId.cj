// KEMRecipientId.cj — 自动翻译
// 源: org.bouncycastle.cms.KEMRecipientId
// 模块: bouncycastle::cms

use bouncycastle::asn1::x500::X500Name
use bouncycastle::cert::selector::X509CertificateHolderSelector
use std::math

class KEMRecipientId {

    public func clone(): Any {
    return KEMRecipientId(this.baseSelector)
    }

    public func match(obj: Any): Bool {
    if (obj instanceof KEMRecipientInformation)        {
            return ((KEMRecipientInformation)obj).getRID().equals(this) {
    }
    return super.match(obj)
    }

}