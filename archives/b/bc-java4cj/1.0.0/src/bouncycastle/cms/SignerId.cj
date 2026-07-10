// SignerId.cj — 自动翻译
// 源: org.bouncycastle.cms.SignerId
// 模块: bouncycastle::cms

use bouncycastle::asn1::x500::X500Name
use bouncycastle::cert::selector::X509CertificateHolderSelector
use bouncycastle::util::Selector
use std::math

class SignerId {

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
    if (!(o instanceof SignerId)) {
        return false
    }
    let id: SignerId = (o as SignerId)
    return this.baseSelector == id.baseSelector
    }

    public func match(obj: Any): Bool {
    if (obj instanceof SignerInformation)        {
            return ((SignerInformation)obj).getSID().equals(this) {
    }
    return baseSelector.match(obj)
    }

    public func clone(): Any {
    return SignerId(this.baseSelector)
    }

}