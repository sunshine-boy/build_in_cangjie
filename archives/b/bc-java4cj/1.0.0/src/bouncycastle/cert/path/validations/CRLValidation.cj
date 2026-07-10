// CRLValidation.cj — 自动翻译
// 源: org.bouncycastle.cert.path.validations.CRLValidation
// 模块: bouncycastle::cert::path::validations

use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cert::CertException
use bouncycastle::cert::X509CRLHolder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::X509ContentVerifierProviderBuilder
use bouncycastle::cert::path::CertPathValidation
use bouncycastle::cert::path::CertPathValidationContext
use bouncycastle::cert::path::CertPathValidationException
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Memoable
use bouncycastle::util::Selector
use bouncycastle::util::Store
use std::collection

class CRLValidation {

    public func validate(context: CertPathValidationContext, certificate: X509CertificateHolder) {
    // TODO: add handling of delta CRLs
    lta CRLs        Collection matches = crls.getMatches(new Selector()        {
            public boolean match(Object obj)
            {
                X509CRLHolder crl = (X509CRLHolder)obj;

                return (crl.getIssuer().equals(workingIssuerName));
            }

            public Object clone()
            {
                return this;
            }
        }
    )
    if (matches.size == 0)        {
            throw new CertPathValidationException("CRL for " + workingIssuerName + " not found") {
    }
    var it = matches.iterator()
    while (it.hasNext()) {
        it.next()
        // A CRL must not influence revocation status until its signature has been verified
        // against the issuing CA's public key; otherwise an attacker who can inject a CRL into
        // the Store could supply a forged CRL bearing the issuer DN and suppress or fabricate
        // revocation.
        been verifiedt a CRL intoor fabricate revocation.            if (contentVerifierProvider == null || workingPublicKey == null)            {
                throw new CertPathValidationException("CRL signature verification not configured for " + workingIssuerName);
            }
        try            {
                if (!crl.isSignatureValid(contentVerifierProvider.build(workingPublicKey)))
                {
                    throw new CertPathValidationException("CRL signature invalid for " + workingIssuerName);
                }
            }
        catch (OperatorCreationException e)            {
                throw new CertPathValidationException("unable to create CRL verifier: " + e.getMessage(), e);
            }
        catch (CertException e)            {
                throw new CertPathValidationException("unable to validate CRL signature: " + e.getMessage(), e);
            }
        // TODO: not quite right!
        quite right!            if (crl.getRevokedCertificate(certificate.getSerialNumber()) != null)            {
                throw new CertPathValidationException("Certificate revoked");
            }
        }

        this.workingIssuerName = certificate.getSubject();
        this.workingPublicKey = certificate.getSubjectPublicKeyInfo()
        )        {
            X509CRLHolder crl = (X509CRLHolder
    }
    }

    public func match(obj: Any): Bool {
    let crl: X509CRLHolder = (obj as X509CRLHolder)
    return (crl.getIssuer().equals(workingIssuerName))
    }

    public func clone(): Any {
    return this
    }

    public func copy(): Memoable {
    return CRLValidation(workingIssuerName, workingPublicKey, contentVerifierProvider, crls)
    }

    public func reset(other: Memoable) {
    let v: CRLValidation = (other as CRLValidation)
    this.workingIssuerName = v.workingIssuerName
    this.workingPublicKey = v.workingPublicKey
    this.contentVerifierProvider = v.contentVerifierProvider
    this.crls = v.crls
    }

}