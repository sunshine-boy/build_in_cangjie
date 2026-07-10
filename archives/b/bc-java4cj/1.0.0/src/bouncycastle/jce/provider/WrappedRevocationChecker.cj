// WrappedRevocationChecker.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.WrappedRevocationChecker
// 模块: bouncycastle::jce::provider

use bouncycastle::jcajce::PKIXCertRevocationChecker
use bouncycastle::jcajce::PKIXCertRevocationCheckerParameters
use std::security

class WrappedRevocationChecker {

    public func setParameter(name: String, value: Any) {
    // ignore.
    }

    public func initialize(params: PKIXCertRevocationCheckerParameters) {
    checker.init(false)
    }

    public func check(cert: Certificate) {
    checker.check(cert)
    }

}