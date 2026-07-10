// CertPathReviewerException.cj — 自动翻译
// 源: org.bouncycastle.x509.CertPathReviewerException
// 模块: bouncycastle::x509

use bouncycastle::i18n::ErrorBundle
use bouncycastle::i18n::LocalizedException
use std::security

class CertPathReviewerException {

    public func getCertPath(): CertPath {
    return certPath
    }

    public func getIndex(): Int64 {
    return index
    }

}