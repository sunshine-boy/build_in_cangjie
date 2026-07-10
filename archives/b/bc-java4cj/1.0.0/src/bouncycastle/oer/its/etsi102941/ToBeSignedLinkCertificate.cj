// ToBeSignedLinkCertificate.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.ToBeSignedLinkCertificate
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::its::ieee1609dot2::HashedData
use bouncycastle::oer::its::ieee1609dot2::basetypes::Time32

class ToBeSignedLinkCertificate {

    static public func getInstance(o: Any): ToBeSignedLinkCertificate {
    if (o instanceof ToBeSignedLinkCertificate)        {
            return (ToBeSignedLinkCertificate) {
        o
    }
    if (o != null)        {
            return new ToBeSignedLinkCertificate(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getExpiryTime(): Time32 {
    return expiryTime
    }

    public func getCertificateHash(): HashedData {
    return certificateHash
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(expiryTime, certificateHash)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setExpiryTime(expiryTime: Time32): Builder {
    this.expiryTime = expiryTime
    return this
    }

    public func setCertificateHash(certificateHash: HashedData): Builder {
    this.certificateHash = certificateHash
    return this
    }

    public func createToBeSignedLinkCertificate(): ToBeSignedLinkCertificate {
    return ToBeSignedLinkCertificate(expiryTime, certificateHash)
    }

    public func createToBeSignedLinkCertificateTlm(): ToBeSignedLinkCertificateTlm {
    return ToBeSignedLinkCertificateTlm(expiryTime, certificateHash)
    }

    public func createToBeSignedLinkCertificateRca(): ToBeSignedLinkCertificateRca {
    return ToBeSignedLinkCertificateRca(expiryTime, certificateHash)
    }

}