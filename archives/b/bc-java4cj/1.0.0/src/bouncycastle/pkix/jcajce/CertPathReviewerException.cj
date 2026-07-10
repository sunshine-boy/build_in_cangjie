// CertPathReviewerException.cj — 自动翻译
// 源: org.bouncycastle.pkix.jcajce.CertPathReviewerException
// 模块: bouncycastle::pkix::jcajce

use bouncycastle::pkix::util::ErrorBundle
use bouncycastle::pkix::util::LocalizedException
use std::security

class CertPathReviewerException {

    public func getCertPath(): CertPath {
    return certPath
    }

    public func getIndex(): Int64 {
    return index
    }

}