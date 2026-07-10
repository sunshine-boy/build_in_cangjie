// PKIXCertPathBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkix.PKIXCertPathBuilder
// 模块: bouncycastle::pkix

use std::collection
use std::security

class PKIXCertPathBuilder {

    public func addCertificate(cert: X509Certificate) {
    certificates.append(cert)
    }

    public func buildPath(targetCert: X509Certificate): Array {
    if (targetCert == null) throw new CertPathBuilderException("target cert required") {
    }
    let path: Array = Array()
    path.append(targetCert)
    return path
    }

    public func getPathLength(): Int64 {
    return certificates.size
    }

}