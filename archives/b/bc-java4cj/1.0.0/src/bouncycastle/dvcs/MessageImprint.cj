// MessageImprint.cj — 自动翻译
// 源: org.bouncycastle.dvcs.MessageImprint
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::x509::DigestInfo

class MessageImprint {

    public func toASN1Structure(): DigestInfo {
    return messageImprint
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof MessageImprint)        {
            return messageImprint == ((MessageImprinto).messageImprint) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return messageImprint.hash()
    }

}