// CertificateReqMessagesBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.CertificateReqMessagesBuilder
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::crmf::CertReqMessages
use bouncycastle::asn1::crmf::CertReqMsg
use std::collection

class CertificateReqMessagesBuilder {

    public func addRequest(request: CertificateRequestMessage) {
    requests.append(request.toASN1Structure())
    }

    public func build(): CertificateReqMessages {
    let certificateReqMessages: CertificateReqMessages = new CertificateReqMessages(            new CertReqMessages((CertReqMsg[])requests.toArray(new CertReqMsg[0])))
    requests.clear()
    return certificateReqMessages
    }

}