// KeyUsageValidation.cj — 自动翻译
// 源: org.bouncycastle.cert.path.validations.KeyUsageValidation
// 模块: bouncycastle::cert::path::validations

use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::KeyUsage
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::path::CertPathValidation
use bouncycastle::cert::path::CertPathValidationContext
use bouncycastle::cert::path::CertPathValidationException
use bouncycastle::util::Memoable

class KeyUsageValidation {

    public func validate(context: CertPathValidationContext, certificate: X509CertificateHolder) {
    context.addHandledExtension(Extension.keyUsage)
    if (!context.isEndEntity())        {
            KeyUsage usage = KeyUsage.fromExtensions(certificate.getExtensions());

            if (usage != null)
            {
                if (!usage.hasUsages(KeyUsage.keyCertSign))
                {
                    throw new CertPathValidationException("Issuer certificate KeyUsage extension does not permit key signing");
                }
            }
            else
            {
                if (isMandatory)
                {
                    throw new CertPathValidationException("KeyUsage extension not present in CA certificate") {
        ;
                }
            }
    }
    }

    public func copy(): Memoable {
    return KeyUsageValidation(isMandatory)
    }

    public func reset(other: Memoable) {
    let v: KeyUsageValidation = (other as KeyUsageValidation)
    this.isMandatory = v.isMandatory
    }

}