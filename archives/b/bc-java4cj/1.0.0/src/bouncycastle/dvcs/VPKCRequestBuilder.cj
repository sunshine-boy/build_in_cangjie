// VPKCRequestBuilder.cj — 自动翻译
// 源: org.bouncycastle.dvcs.VPKCRequestBuilder
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::dvcs::CertEtcToken
use bouncycastle::asn1::dvcs::DVCSRequestInformationBuilder
use bouncycastle::asn1::dvcs::DVCSTime
use bouncycastle::asn1::dvcs::Data
use bouncycastle::asn1::dvcs::ServiceType
use bouncycastle::asn1::dvcs::TargetEtcChain
use bouncycastle::asn1::x509::Extension
use bouncycastle::cert::X509CertificateHolder
use std::collection

class VPKCRequestBuilder {

    public func addTargetChain(cert: X509CertificateHolder) {
    chains.append(new TargetEtcChain(new CertEtcToken(CertEtcToken.TAG_CERTIFICATE, cert.toASN1Structure())))
    }

    public func setRequestTime(requestTime: Date) {
    requestInformationBuilder.setRequestTime(new DVCSTime(requestTime))
    }

    public func build(): DVCSRequest {
    let data: Data = new Data((TargetEtcChain[])chains.toArray(new TargetEtcChain[chains.size]))
    return createDVCRequest(data)
    }

}