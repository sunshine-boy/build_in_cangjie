// SharedAtRequest.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.SharedAtRequest
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::its::etsi102941::basetypes::CertificateFormat
use bouncycastle::oer::its::etsi102941::basetypes::CertificateSubjectAttributes
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8

class SharedAtRequest {

    static public func getInstance(o: Any): SharedAtRequest {
    if (o instanceof SharedAtRequest)        {
            return (SharedAtRequest) {
        o
    }
    if (o != null)        {
            return new SharedAtRequest(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getEaId(): HashedId8 {
    return eaId
    }

    public func getKeyTag(): ASN1OctetString {
    return keyTag
    }

    public func getCertificateFormat(): CertificateFormat {
    return certificateFormat
    }

    public func getRequestedSubjectAttributes(): CertificateSubjectAttributes {
    return requestedSubjectAttributes
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{eaId, keyTag, certificateFormat, requestedSubjectAttributes}
    )
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setEaId(eaId: HashedId8): Builder {
    this.eaId = eaId
    return this
    }

    public func setKeyTag(keyTag: ASN1OctetString): Builder {
    this.keyTag = keyTag
    return this
    }

    public func setCertificateFormat(certificateFormat: CertificateFormat): Builder {
    this.certificateFormat = certificateFormat
    return this
    }

    public func setRequestedSubjectAttributes(requestedSubjectAttributes: CertificateSubjectAttributes): Builder {
    this.requestedSubjectAttributes = requestedSubjectAttributes
    return this
    }

    public func createSharedAtRequest(): SharedAtRequest {
    return SharedAtRequest(eaId, keyTag, certificateFormat, requestedSubjectAttributes)
    }

}