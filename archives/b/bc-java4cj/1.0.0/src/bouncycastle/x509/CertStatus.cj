// CertStatus.cj — 自动翻译
// 源: org.bouncycastle.x509.CertStatus
// 模块: bouncycastle::x509

use std::collection

class CertStatus {

    public func getRevocationDate(): Date {
    return revocationDate
    }

    public func setRevocationDate(revocationDate: Date) {
    this.revocationDate = revocationDate
    }

    public func getCertStatus(): Int64 {
    return certStatus
    }

    public func setCertStatus(certStatus: Int64) {
    this.certStatus = certStatus
    }

}