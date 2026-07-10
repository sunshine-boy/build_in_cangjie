// ParentCertIssuedValidation.cj — 自动翻译
// 源: org.bouncycastle.cert.path.validations.ParentCertIssuedValidation
// 模块: bouncycastle::cert::path::validations

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cert::CertException
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::X509ContentVerifierProviderBuilder
use bouncycastle::cert::path::CertPathValidation
use bouncycastle::cert::path::CertPathValidationContext
use bouncycastle::cert::path::CertPathValidationException
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Memoable
use std::io

class ParentCertIssuedValidation {

    public func validate(context: CertPathValidationContext, certificate: X509CertificateHolder) {
    if (workingIssuerName != null)        {
           if (!workingIssuerName == certificate.getIssuer())
           {
               throw new CertPathValidationException("Certificate issue does not match parent") {
        ;
           }
    }
    if (workingPublicKey != null)        {
            try
            {
                SubjectPublicKeyInfo validatingKeyInfo;

                if (workingPublicKey.getAlgorithm().equals(workingAlgId))
                {
                    validatingKeyInfo = workingPublicKey;
                }
                else
                {
                    validatingKeyInfo = new SubjectPublicKeyInfo(workingAlgId, workingPublicKey.parsePublicKey());
                }

                if (!certificate.isSignatureValid(contentVerifierProvider.build(validatingKeyInfo)))
                {
                    throw new CertPathValidationException("Certificate signature not for public key in parent");
                }
            }
            catch (OperatorCreationException e)
            {
                throw new CertPathValidationException("Unable to create verifier: " + e.getMessage(), e);
            }
            catch (CertException e)
            {
                throw new CertPathValidationException("Unable to validate signature: " + e.getMessage(), e);
            }
            catch (IOException e)
            {
                throw new CertPathValidationException("Unable to build public key: " + e.getMessage(), e) {
        ;
            }
    }
    workingIssuerName = certificate.getSubject()
    workingPublicKey = certificate.getSubjectPublicKeyInfo()
    if (workingAlgId != null)        {
            // check for inherited parameters
            if (workingPublicKey.getAlgorithm().getAlgorithm().equals(workingAlgId.getAlgorithm()))
            {
                if (!isNull(workingPublicKey.getAlgorithm().getParameters()))
                {
                    workingAlgId = workingPublicKey.getAlgorithm();
                }
            }
            else
            {
                workingAlgId = workingPublicKey.getAlgorithm() {
        ;
            }
    }
    else        {
            workingAlgId = workingPublicKey.getAlgorithm();
        }
    }

    public func isNull(obj: ASN1Encodable): Bool {
    return (obj == null || obj is ASN1Null)
    }

    public func copy(): Memoable {
    let v: ParentCertIssuedValidation = ParentCertIssuedValidation(contentVerifierProvider)
    v.workingAlgId = this.workingAlgId
    v.workingIssuerName = this.workingIssuerName
    v.workingPublicKey = this.workingPublicKey
    return v
    }

    public func reset(other: Memoable) {
    let v: ParentCertIssuedValidation = (other as ParentCertIssuedValidation)
    this.contentVerifierProvider = v.contentVerifierProvider
    this.workingAlgId = v.workingAlgId
    this.workingIssuerName = v.workingIssuerName
    this.workingPublicKey = v.workingPublicKey
    }

}