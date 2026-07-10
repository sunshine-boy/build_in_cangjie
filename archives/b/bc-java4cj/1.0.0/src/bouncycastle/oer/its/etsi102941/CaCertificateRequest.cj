// CaCertificateRequest.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.CaCertificateRequest
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::its::etsi102941::basetypes::CertificateSubjectAttributes
use bouncycastle::oer::its::etsi102941::basetypes::PublicKeys

class CaCertificateRequest {

    static public func getInstance(o: Any): CaCertificateRequest {
    if (o instanceof CaCertificateRequest)        {
            return (CaCertificateRequest) {
        o
    }
    if (o != null)        {
            return new CaCertificateRequest(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getPublicKeys(): PublicKeys {
    return publicKeys
    }

    public func getRequestedSubjectAttributes(): CertificateSubjectAttributes {
    return requestedSubjectAttributes
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(publicKeys, requestedSubjectAttributes)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setPublicKeys(publicKeys: PublicKeys): Builder {
    this.publicKeys = publicKeys
    return this
    }

    public func setRequestedSubjectAttributes(requestedSubjectAttributes: CertificateSubjectAttributes): Builder {
    this.requestedSubjectAttributes = requestedSubjectAttributes
    return this
    }

    public func createCaCertificateRequest(): CaCertificateRequest {
    return CaCertificateRequest(publicKeys, requestedSubjectAttributes)
    }

}