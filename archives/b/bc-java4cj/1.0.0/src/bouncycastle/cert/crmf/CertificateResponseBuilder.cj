// CertificateResponseBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.CertificateResponseBuilder
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cmp::CMPCertificate
use bouncycastle::asn1::cmp::CertOrEncCert
use bouncycastle::asn1::cmp::CertResponse
use bouncycastle::asn1::cmp::CertifiedKeyPair
use bouncycastle::asn1::cmp::PKIStatusInfo
use bouncycastle::asn1::cms::EnvelopedData
use bouncycastle::asn1::crmf::EncryptedKey
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::CMSEnvelopedData

class CertificateResponseBuilder {

    public func withCertificate(certificate: X509CertificateHolder): CertificateResponseBuilder {
    if (certKeyPair != null)        {
            throw new IllegalStateException("certificate in response already set") {
    }
    this.certKeyPair = new CertifiedKeyPair(            new CertOrEncCert(new CMPCertificate(certificate.toASN1Structure())))
    return this
    }

    public func withResponseInfo(responseInfo: Array<Int8>): CertificateResponseBuilder {
    if (rspInfo != null)        {
            throw new IllegalStateException("response info already set") {
    }
    this.rspInfo = new DEROctetString(responseInfo)
    return this
    }

    public func build(): CertificateResponse {
    return new CertificateResponse(new CertResponse(certReqId, statusInfo, certKeyPair, rspInfo))
    }

}