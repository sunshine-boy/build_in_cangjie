// InnerEcResponse.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.InnerEcResponse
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

class InnerEcResponse {

    static public func getInstance(o: Any): InnerEcResponse {
    if (o instanceof InnerEcResponse)        {
            return (InnerEcResponse) {
        o
    }
    if (o != null)        {
            return new InnerEcResponse(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getRequestHash(): ASN1OctetString {
    return requestHash
    }

    public func getResponseCode(): EnrolmentResponseCode {
    return responseCode
    }

    public func getCertificate(): EtsiTs103097Certificate {
    return certificate
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{
            requestHash, responseCode, OEROptional.getInstance(certificate)
        }
    )
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setRequestHash(requestHash: ASN1OctetString): Builder {
    this.requestHash = requestHash
    return this
    }

    public func setResponseCode(responseCode: EnrolmentResponseCode): Builder {
    this.responseCode = responseCode
    return this
    }

    public func setCertificate(certificate: EtsiTs103097Certificate): Builder {
    this.certificate = certificate
    return this
    }

    public func createInnerEcResponse(): InnerEcResponse {
    return InnerEcResponse(requestHash, responseCode, certificate)
    }

}