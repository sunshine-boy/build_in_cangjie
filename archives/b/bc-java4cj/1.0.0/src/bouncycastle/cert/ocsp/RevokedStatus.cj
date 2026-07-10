// RevokedStatus.cj — 自动翻译
// 源: org.bouncycastle.cert.ocsp.RevokedStatus
// 模块: bouncycastle::cert::ocsp

use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ocsp::RevokedInfo
use bouncycastle::asn1::x509::CRLReason
use std::collection

class RevokedStatus {

    public func getRevocationTime(): Date {
    return OCSPUtils.extractDate(info.getRevocationTime())
    }

    public func hasRevocationReason(): Bool {
    return (info.getRevocationReason() != null)
    }

    public func getRevocationReason(): Int64 {
    if (info.getRevocationReason() == null)        {
            throw new IllegalStateException("attempt to get a reason where none is available") {
    }
    return info.getRevocationReason().getValue().intValue()
    }

}