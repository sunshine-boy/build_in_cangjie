// PKIXIdentity.cj — 自动翻译
// 源: org.bouncycastle.pkix.PKIXIdentity
// 模块: bouncycastle::pkix

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectKeyIdentifier
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::KeyTransRecipientId
use bouncycastle::cms::RecipientId

class for {

    public func getPrivateKeyInfo(): PrivateKeyInfo {
    return privateKeyInfo
    }

    public func getCertificate(): X509CertificateHolder {
    return certificateHolders[0]
    }

    public func getCertificateChain(): Array<X509CertificateHolder> {
    let rv: Array<X509CertificateHolder> = Array<X509CertificateHolder>(certificateHolders.size)
    Array::copyOf(certificateHolders,  rv.size)
    return rv
    }

    public func getRecipientId(): RecipientId {
    // TODO: handle key agreement
    greement        return new KeyTransRecipientId(certificateHolders[0].getIssuer(), certificateHolders[0].getSerialNumber(), getSubjectKeyIdentifier())
    }

    public func getSubjectKeyIdentifier(): Array<Int8> {
    let subId: SubjectKeyIdentifier = SubjectKeyIdentifier.fromExtensions(certificateHolders[0].getExtensions())
    if (subId == null) {
        return null
    }
    return subId.getKeyIdentifier()
    }

}