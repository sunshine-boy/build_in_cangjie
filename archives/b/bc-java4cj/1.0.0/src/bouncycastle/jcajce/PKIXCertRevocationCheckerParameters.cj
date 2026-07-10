// PKIXCertRevocationCheckerParameters.cj — 自动翻译
// 源: org.bouncycastle.jcajce.PKIXCertRevocationCheckerParameters
// 模块: bouncycastle::jcajce

use std::collection
use std::security

class PKIXCertRevocationCheckerParameters {

    public func getParamsPKIX(): PKIXExtendedParameters {
    return paramsPKIX
    }

    public func getValidDate(): Date {
    return new Date(validDate.timestamp())
    }

    public func getCertPath(): CertPath {
    return certPath
    }

    public func getIndex(): Int64 {
    return index
    }

    public func getSigningCert(): X509Certificate {
    return signingCert
    }

    public func getWorkingPublicKey(): PublicKey {
    return workingPublicKey
    }

}