// CertificateReqMessages.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.CertificateReqMessages
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::cmp::PKIBody
use bouncycastle::asn1::crmf::CertReqMessages
use bouncycastle::asn1::crmf::CertReqMsg

class CertificateReqMessages {

    static public func fromPKIBody(pkiBody: PKIBody): CertificateReqMessages {
    if (!isCertificateRequestMessages(pkiBody.getType()))        {
            throw new IllegalArgumentException("content of PKIBody wrong type: " + pkiBody.getType()) {
    }
    return new CertificateReqMessages(CertReqMessages.getInstance(pkiBody.getContent()))
    }

    static public func isCertificateRequestMessages(bodyType: Int64): Bool {
    match (bodyType) {
        case PKIBody.TYPE_INIT_REQ =>
        case PKIBody.TYPE_CERT_REQ =>
        case PKIBody.TYPE_KEY_UPDATE_REQ =>
        case PKIBody.TYPE_KEY_RECOVERY_REQ =>
        case PKIBody.TYPE_CROSS_CERT_REQ =>
        return true
    }
    }

    public func getRequests(): Array<CertificateRequestMessage> {
    let requestMessages: Array<CertificateRequestMessage> = Array<CertificateRequestMessage>(reqs.size)
    var i = 0
    while (i != requestMessages.size) {
        requestMessages[i] = new CertificateRequestMessage(reqs[i])
        i++
    }
    return requestMessages
    }

    public func toASN1Structure(): CertReqMessages {
    return CertReqMessages(reqs)
    }

}