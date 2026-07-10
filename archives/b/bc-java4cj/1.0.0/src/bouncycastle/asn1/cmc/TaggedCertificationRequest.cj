// TaggedCertificationRequest.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.TaggedCertificationRequest
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class TaggedCertificationRequest {

    static public func getInstance(o: Any): TaggedCertificationRequest {
    if (o instanceof TaggedCertificationRequest)        {
            return (TaggedCertificationRequest) {
        o
    }
    if (o != null)        {
            return new TaggedCertificationRequest(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getBodyPartID(): BodyPartID {
    return bodyPartID
    }

    public func getCertificationRequest(): CertificationRequest {
    return certificationRequest
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(bodyPartID, certificationRequest)
    }

}