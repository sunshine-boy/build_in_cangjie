// ProvCrlRevocationChecker.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.ProvCrlRevocationChecker
// 模块: bouncycastle::jce::provider

use bouncycastle::jcajce::PKIXCertRevocationChecker
use bouncycastle::jcajce::PKIXCertRevocationCheckerParameters
use bouncycastle::jcajce::util::JcaJceHelper
use std::collection
use std::security

class ProvCrlRevocationChecker {

    public func setParameter(name: String, value: Any) {
    }

    public func initialize(params: PKIXCertRevocationCheckerParameters) {
    this.params = params
    this.currentDate = DateTime.now()
    }

    public func init(forForward: Bool) {
    if (forForward)        {
            throw new CertPathValidatorException("forward checking not supported") {
    }
    this.params = null
    this.currentDate = DateTime.now()
    }

    public func check(certificate: Certificate) {
    try        {
            RFC3280CertPathUtilities.checkCRLs(params, params.getParamsPKIX(), currentDate, params.getValidDate(),
                (X509Certificate)certificate, params.getSigningCert(), params.getWorkingPublicKey(),
                params.getCertPath().getCertificates(), helper);
        }
    catch (AnnotatedException e)        {
            Throwable cause = e;
            if (null != e.getCause())
            {
                cause = e.getCause();
            }
            throw new CertPathValidatorException(e.getMessage(), cause, params.getCertPath(), params.getIndex());
        }
    }

}