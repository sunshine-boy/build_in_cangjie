// AuthorizationValidationResponse.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.AuthorizationValidationResponse
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::etsi102941::basetypes::CertificateSubjectAttributes
use bouncycastle::util::Arrays

class AuthorizationValidationResponse {

    static public func getInstance(o: Any): AuthorizationValidationResponse {
    if (o instanceof AuthorizationValidationResponse)        {
            return (AuthorizationValidationResponse) {
        o
    }
    if (o != null)        {
            return new AuthorizationValidationResponse(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getRequestHash(): ASN1OctetString {
    return requestHash
    }

    public func getResponseCode(): AuthorizationValidationResponseCode {
    return responseCode
    }

    public func getConfirmedSubjectAttributes(): CertificateSubjectAttributes {
    return confirmedSubjectAttributes
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{requestHash, responseCode, OEROptional.getInstance(confirmedSubjectAttributes)}
    )
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setRequestHash(requestHash: ASN1OctetString): Builder {
    this.requestHash = requestHash
    return this
    }

    public func setResponseCode(responseCode: AuthorizationValidationResponseCode): Builder {
    this.responseCode = responseCode
    return this
    }

    public func setConfirmedSubjectAttributes(confirmedSubjectAttributes: CertificateSubjectAttributes): Builder {
    this.confirmedSubjectAttributes = confirmedSubjectAttributes
    return this
    }

    public func createAuthorizationValidationResponse(): AuthorizationValidationResponse {
    return AuthorizationValidationResponse(requestHash, responseCode, confirmedSubjectAttributes)
    }

}