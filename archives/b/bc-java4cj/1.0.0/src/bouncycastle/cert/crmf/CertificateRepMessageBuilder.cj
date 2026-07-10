// CertificateRepMessageBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.CertificateRepMessageBuilder
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::cmp::CMPCertificate
use bouncycastle::asn1::cmp::CertRepMessage
use bouncycastle::asn1::cmp::CertResponse
use bouncycastle::cert::X509CertificateHolder
use std::collection

class CertificateRepMessageBuilder {

    public func addCertificateResponse(response: CertificateResponse): CertificateRepMessageBuilder {
    responses.append(response.toASN1Structure())
    return this
    }

    public func build(): CertificateRepMessage {
    var repMessage: CertRepMessage
    if (caCerts.size != 0)        {
            repMessage = new CertRepMessage(caCerts, (CertResponse[])responses.toArray(new CertResponse[0])) {
    }
    else        {
            // older versions of CertRepMessage need null if no caCerts.
            repMessage = new CertRepMessage(null, (CertResponse[])responses.toArray(new CertResponse[0]));
        }
    responses.clear()
    return CertificateRepMessage(repMessage)
    }

}