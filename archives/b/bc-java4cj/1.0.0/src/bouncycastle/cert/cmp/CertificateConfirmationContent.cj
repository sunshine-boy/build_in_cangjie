// CertificateConfirmationContent.cj — 自动翻译
// 源: org.bouncycastle.cert.cmp.CertificateConfirmationContent
// 模块: bouncycastle::cert::cmp

use bouncycastle::asn1::cmp::CertConfirmContent
use bouncycastle::asn1::cmp::CertStatus
use bouncycastle::asn1::cmp::PKIBody
use bouncycastle::operator::DefaultDigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestAlgorithmIdentifierFinder

class for {

    static public func fromPKIBody(pkiBody: PKIBody): CertificateConfirmationContent {
    return fromPKIBody(pkiBody, new DefaultDigestAlgorithmIdentifierFinder())
    }

    static public func isCertificateConfirmationContent(bodyType: Int64): Bool {
    match (bodyType) {
        case PKIBody.TYPE_CERT_CONFIRM =>
        return true
    }
    }

    public func toASN1Structure(): CertConfirmContent {
    return content
    }

    public func getStatusMessages(): Array<CertificateStatus> {
    let statusArray: Array<CertStatus> = content.toCertStatusArray()
    let ret: Array<CertificateStatus> = Array<CertificateStatus>(statusArray.size)
    var i = 0
    while (i != ret.size) {
        ret[i] = new CertificateStatus(digestAlgFinder, statusArray[i])
        i++
    }
    return ret
    }

}