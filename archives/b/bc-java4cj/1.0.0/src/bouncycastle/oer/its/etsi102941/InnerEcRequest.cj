// InnerEcRequest.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.InnerEcRequest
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
use bouncycastle::oer::its::etsi102941::basetypes::PublicKeys
use bouncycastle::util::Arrays

class InnerEcRequest {

    static public func getInstance(o: Any): InnerEcRequest {
    if (o instanceof InnerEcRequest)        {
            return (InnerEcRequest) {
        o
    }
    if (o != null)        {
            return new InnerEcRequest(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getItsId(): ASN1OctetString {
    return itsId
    }

    public func getCertificateFormat(): CertificateFormat {
    return certificateFormat
    }

    public func getPublicKeys(): PublicKeys {
    return publicKeys
    }

    public func getRequestedSubjectAttributes(): CertificateSubjectAttributes {
    return requestedSubjectAttributes
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{itsId, certificateFormat, publicKeys, requestedSubjectAttributes}
    )
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setItsId(itsId: ASN1OctetString): Builder {
    this.itsId = itsId
    return this
    }

    public func setCertificateFormat(certificateFormat: CertificateFormat): Builder {
    this.certificateFormat = certificateFormat
    return this
    }

    public func setPublicKeys(publicKeys: PublicKeys): Builder {
    this.publicKeys = publicKeys
    return this
    }

    public func setRequestedSubjectAttributes(requestedSubjectAttributes: CertificateSubjectAttributes): Builder {
    this.requestedSubjectAttributes = requestedSubjectAttributes
    return this
    }

    public func createInnerEcRequest(): InnerEcRequest {
    return InnerEcRequest(itsId, certificateFormat, publicKeys, requestedSubjectAttributes)
    }

}