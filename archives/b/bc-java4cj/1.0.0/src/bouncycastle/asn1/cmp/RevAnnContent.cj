// RevAnnContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.RevAnnContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::crmf::CertId
use bouncycastle::asn1::x509::Extensions

class RevAnnContent {

    static public func getInstance(o: Any): RevAnnContent {
    if (o instanceof RevAnnContent)        {
            return (RevAnnContent) {
        o
    }
    if (o != null)        {
            return new RevAnnContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getStatus(): PKIStatus {
    return status
    }

    public func getCertId(): CertId {
    return certId
    }

    public func getWillBeRevokedAt(): ASN1GeneralizedTime {
    return willBeRevokedAt
    }

    public func getBadSinceDate(): ASN1GeneralizedTime {
    return badSinceDate
    }

    public func getCrlDetails(): Extensions {
    return crlDetails
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(5)
    v.append(status)
    v.append(certId)
    v.append(willBeRevokedAt)
    v.append(badSinceDate)
    if (crlDetails != null)        {
            v.add(crlDetails) {
    }
    return DERSequence(v)
    }

}