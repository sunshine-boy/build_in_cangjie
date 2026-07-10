// PKIXCertPathBuilderResult.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.PKIXCertPathBuilderResult
// 模块: bouncycastle::jce::cert

use std::security

class represents {

    public func getCertPath(): CertPath {
    return certPath
    }

    public func toString(): String {
    let s: StringBuilder = StringBuilder()
    s.append("PKIXCertPathBuilderResult: [\n")
    s.append("  Certification Path: ").append(getCertPath()).append('\n')
    s.append("  Trust Anchor: ").append(getTrustAnchor()).append('\n')
    s.append("  Policy Tree: ").append(getPolicyTree()).append('\n')
    s.append("  Subject Public Key: ").append(getPublicKey()).append("\n]")
    return s.toString()
    }

}