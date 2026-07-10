// InnerAtResponse.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.InnerAtResponse
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::etsi103097::EtsiTs103097Certificate
use bouncycastle::util::Arrays

class InnerAtResponse {

    static public func getInstance(o: Any): InnerAtResponse {
    if (o instanceof InnerAtResponse)        {
            return (InnerAtResponse) {
        o
    }
    if (o != null)        {
            return new InnerAtResponse(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getRequestHash(): ASN1OctetString {
    return requestHash
    }

    public func getResponseCode(): AuthorizationResponseCode {
    return responseCode
    }

    public func getCertificate(): EtsiTs103097Certificate {
    return certificate
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{requestHash, responseCode, OEROptional.getInstance(certificate)}
    )
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setRequestHash(requestHash: ASN1OctetString): Builder {
    this.requestHash = requestHash
    return this
    }

    public func setResponseCode(responseCode: AuthorizationResponseCode): Builder {
    this.responseCode = responseCode
    return this
    }

    public func setCertificate(certificate: EtsiTs103097Certificate): Builder {
    this.certificate = certificate
    return this
    }

    public func createInnerAtResponse(): InnerAtResponse {
    return InnerAtResponse(requestHash, responseCode, certificate)
    }

}