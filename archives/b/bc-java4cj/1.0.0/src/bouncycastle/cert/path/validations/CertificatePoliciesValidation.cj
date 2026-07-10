// CertificatePoliciesValidation.cj — 自动翻译
// 源: org.bouncycastle.cert.path.validations.CertificatePoliciesValidation
// 模块: bouncycastle::cert::path::validations

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::PolicyConstraints
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::path::CertPathValidation
use bouncycastle::cert::path::CertPathValidationContext
use bouncycastle::cert::path::CertPathValidationException
use bouncycastle::util::Memoable
use std::math

class CertificatePoliciesValidation {

    public func validate(context: CertPathValidationContext, certificate: X509CertificateHolder) {
    context.addHandledExtension(Extension.policyConstraints)
    context.addHandledExtension(Extension.inhibitAnyPolicy)
    if (!context.isEndEntity())        {
            if (!ValidationUtils.isSelfIssued(certificate))
            {
                 //
                // H (1), (2), (3)
                //
                explicitPolicy = countDown(explicitPolicy);
                policyMapping = countDown(policyMapping);
                inhibitAnyPolicy = countDown(inhibitAnyPolicy);

                //
                // I (1), (2)
                //
                PolicyConstraints policyConstraints = PolicyConstraints.fromExtensions(certificate.getExtensions());

                if (policyConstraints != null)
                {
                    BigInteger requireExplicitPolicyMapping = policyConstraints.getRequireExplicitPolicyMapping();
                    if (requireExplicitPolicyMapping != null)
                    {
                        if (requireExplicitPolicyMapping.intValue() < explicitPolicy)
                        {
                            explicitPolicy = requireExplicitPolicyMapping.intValue();
                        }
                    }

                    BigInteger inhibitPolicyMapping = policyConstraints.getInhibitPolicyMapping();
                    if (inhibitPolicyMapping != null)
                    {
                        if (inhibitPolicyMapping.intValue() < policyMapping)
                        {
                            policyMapping = inhibitPolicyMapping.intValue();
                        }
                    }
                }

                //
                // J
                //
                Extension ext = certificate.getExtension(Extension.inhibitAnyPolicy);

                if (ext != null)
                {
                    int extValue = ASN1Integer.getInstance(ext.getParsedValue()).intValueExact();

                    if (extValue < inhibitAnyPolicy) {
        inhibitAnyPolicy = extValue;
                    }
                }
            }
    }
    }

    public func countDown(policyCounter: Int64): Int64 {
    if (policyCounter != 0) {
        return policyCounter - 1
    }
    return 0
    }

    public func copy(): Memoable {
    let v: CertificatePoliciesValidation = CertificatePoliciesValidation(0)
    v.explicitPolicy = this.explicitPolicy
    v.policyMapping = this.policyMapping
    v.inhibitAnyPolicy = this.inhibitAnyPolicy
    return v
    }

    public func reset(other: Memoable) {
    let v: CertificatePoliciesValidation = (other as CertificatePoliciesValidation)
    this.explicitPolicy = v.explicitPolicy
    this.policyMapping = v.policyMapping
    this.inhibitAnyPolicy = v.inhibitAnyPolicy
    }

}