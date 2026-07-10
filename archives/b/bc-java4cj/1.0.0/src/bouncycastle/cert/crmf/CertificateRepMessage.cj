// CertificateRepMessage.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.CertificateRepMessage
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::cmp::CMPCertificate
use bouncycastle::asn1::cmp::CertRepMessage
use bouncycastle::asn1::cmp::CertResponse
use bouncycastle::asn1::cmp::PKIBody
use bouncycastle::cert::X509CertificateHolder
use std::collection

class CertificateRepMessage {

    static public func fromPKIBody(pkiBody: PKIBody): CertificateRepMessage {
    if (!isCertificateRepMessage(pkiBody.getType()))        {
            throw new IllegalArgumentException("content of PKIBody wrong type: " + pkiBody.getType()) {
    }
    return new CertificateRepMessage(CertRepMessage.getInstance(pkiBody.getContent()))
    }

    static public func isCertificateRepMessage(bodyType: Int64): Bool {
    match (bodyType) {
        case PKIBody.TYPE_INIT_REP =>
        case PKIBody.TYPE_CERT_REP =>
        case PKIBody.TYPE_KEY_UPDATE_REP =>
        case PKIBody.TYPE_CROSS_CERT_REP =>
        return true
    }
    }

    public func getResponses(): Array<CertificateResponse> {
    let responses: Array<CertificateResponse> = Array<CertificateResponse>(resps.size)
    var i = 0
    while (i != responses.size) {
        responses[i] = new CertificateResponse(resps[i])
        i++
    }
    return responses
    }

    public func getX509Certificates(): Array<X509CertificateHolder> {
    let certs: X509CertificateHolder = ArrayList()
    var i = 0
    while (i != caCerts.size) {
        if (caCerts[i].isX509v3PKCert())            {
                certs.append(new X509CertificateHolder(caCerts[i].getX509v3PKCert())) {
        }
        i++
    }
    return (certs.toArray(new X509CertificateHolder[0]) as Array<X509CertificateHolder>)
    }

    public func isOnlyX509PKCertificates(): Bool {
    let isOnlyX509: Bool = true
    var i = 0
    while (i != caCerts.size) {
        isOnlyX509 &= caCerts[i].isX509v3PKCert()
        i++
    }
    return isOnlyX509
    }

    public func getCMPCertificates(): Array<CMPCertificate> {
    let certs: Array<CMPCertificate> = Array<CMPCertificate>(caCerts.size)
    Array::copyOf(caCerts,  certs.size)
    return certs
    }

    public func toASN1Structure(): CertRepMessage {
    return CertRepMessage(caCerts, resps)
    }

}