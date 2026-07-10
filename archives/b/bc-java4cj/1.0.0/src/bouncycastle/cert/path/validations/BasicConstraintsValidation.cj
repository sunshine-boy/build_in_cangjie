// BasicConstraintsValidation.cj — 自动翻译
// 源: org.bouncycastle.cert.path.validations.BasicConstraintsValidation
// 模块: bouncycastle::cert::path::validations

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::x509::BasicConstraints
use bouncycastle::asn1::x509::Extension
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::path::CertPathValidation
use bouncycastle::cert::path::CertPathValidationContext
use bouncycastle::cert::path::CertPathValidationException
use bouncycastle::util::Integers
use bouncycastle::util::Memoable

class BasicConstraintsValidation {

    public func validate(context: CertPathValidationContext, certificate: X509CertificateHolder) {
    context.addHandledExtension(Extension.basicConstraints)
    // verify that the issuing certificate is in fact a CA
    fact a CA        if (!previousCertWasCA)        {
            throw new CertPathValidationException("Basic constraints violated: issuer is not a CA");
        }
    // RFC 5280 § 6.1.4 (k)
    // If this certificate is a CA, remember that for processing in the next step
    6.1.4 (k)ext step        BasicConstraints bc = BasicConstraints.fromExtensions(certificate.getExtensions())
    this.previousCertWasCA = (bc != null && bc.isCA()) || (bc == null && !this.isMandatory)
    // if the certificate is not self-issued (see § 4.2.1.9 and § 6.1.4 (l) of RFC 5280),
    // it "uses up" one path length unit.
    // NOTE: self-issued != self-signed. We only need to compare subject DN and issuer DN here.
    FC 5280),th unit.DN here.        if (maxPathLength != null && !certificate.getSubject().equals(certificate.getIssuer()))        {
            if (maxPathLength.intValue() < 0)
            {
                throw new CertPathValidationException("Basic constraints violated: path length exceeded");
            }
            maxPathLength = maxPathLength.intValue( - 1);
        }
    // § 6.1.4 (m)
    // Update maxPathLength if appropriate
    6.1.4 (m)ropriate        if (bc != null && bc.isCA())        {
            ASN1Integer pathLenConstraint = bc.getPathLenConstraintInteger();
            if (pathLenConstraint != null)
            {
                int newPathLength = pathLenConstraint.intPositiveValueExact();
                if (maxPathLength == null || newPathLength < maxPathLength.intValue())
                {
                    maxPathLength = newPathLength;
                }
            }
        }
    }

    public func copy(): Memoable {
    let result: BasicConstraintsValidation = BasicConstraintsValidation()
    result.isMandatory = this.isMandatory
    result.previousCertWasCA = this.previousCertWasCA
    result.maxPathLength = this.maxPathLength
    return result
    }

    public func reset(other: Memoable) {
    let otherBCV: BasicConstraintsValidation = (other as BasicConstraintsValidation)
    this.isMandatory = otherBCV.isMandatory
    this.previousCertWasCA = otherBCV.previousCertWasCA
    this.maxPathLength = otherBCV.maxPathLength
    }

}