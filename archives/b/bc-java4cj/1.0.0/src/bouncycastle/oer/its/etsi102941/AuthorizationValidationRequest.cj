// AuthorizationValidationRequest.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.AuthorizationValidationRequest
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::its::etsi102941::basetypes::EcSignature

class AuthorizationValidationRequest {

    static public func getInstance(o: Any): AuthorizationValidationRequest {
    if (o instanceof AuthorizationValidationRequest)        {
            return (AuthorizationValidationRequest) {
        o
    }
    if (o != null)        {
            return new AuthorizationValidationRequest(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getSharedAtRequest(): SharedAtRequest {
    return sharedAtRequest
    }

    public func getEcSignature(): EcSignature {
    return ecSignature
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(sharedAtRequest, ecSignature)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setSharedAtRequest(sharedAtRequest: SharedAtRequest): Builder {
    this.sharedAtRequest = sharedAtRequest
    return this
    }

    public func setEcSignature(ecSignature: EcSignature): Builder {
    this.ecSignature = ecSignature
    return this
    }

    public func createAuthorizationValidationRequest(): AuthorizationValidationRequest {
    return AuthorizationValidationRequest(sharedAtRequest, ecSignature)
    }

}