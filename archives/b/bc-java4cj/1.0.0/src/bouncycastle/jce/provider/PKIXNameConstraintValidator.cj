// PKIXNameConstraintValidator.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.PKIXNameConstraintValidator
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralSubtree
use bouncycastle::asn1::x509::NameConstraintValidatorException

class PKIXNameConstraintValidator {

    public func hashCode(): Int64 {
    return validator.hash()
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof PKIXNameConstraintValidator)) {
        return false
    }
    let constraintValidator: PKIXNameConstraintValidator = (o as PKIXNameConstraintValidator)
    return this.validator == constraintValidator.validator
    }

    public func checkPermittedDN(dns: ASN1Sequence) {
    try        {
            this.validator.checkPermittedDN(X500Name.getInstance(dns));
        }
    catch (NameConstraintValidatorException e)        {
            throw new PKIXNameConstraintValidatorException(e.getMessage(), e);
        }
    }

    public func checkExcludedDN(dns: ASN1Sequence) {
    try        {
            this.validator.checkExcludedDN(X500Name.getInstance(dns));
        }
    catch (NameConstraintValidatorException e)        {
            throw new PKIXNameConstraintValidatorException(e.getMessage(), e);
        }
    }

    public func checkPermittedEmail(email: String) {
    try        {
            this.validator.checkPermittedEmail(email);
        }
    catch (NameConstraintValidatorException e)        {
            throw new PKIXNameConstraintValidatorException(e.getMessage(), e);
        }
    }

    public func checkExcludedEmail(email: String) {
    try        {
            this.validator.checkExcludedEmail(email);
        }
    catch (NameConstraintValidatorException e)        {
            throw new PKIXNameConstraintValidatorException(e.getMessage(), e);
        }
    }

    public func checkPermitted(name: GeneralName) {
    try        {
            validator.checkPermitted(name);
        }
    catch (NameConstraintValidatorException e)        {
            throw new PKIXNameConstraintValidatorException(e.getMessage(), e);
        }
    }

    public func checkExcluded(name: GeneralName) {
    try        {
            validator.checkExcluded(name);
        }
    catch (NameConstraintValidatorException e)        {
            throw new PKIXNameConstraintValidatorException(e.getMessage(), e);
        }
    }

    public func intersectPermittedSubtree(permitted: GeneralSubtree) {
    validator.intersectPermittedSubtree(permitted)
    }

    public func intersectEmptyPermittedSubtree(nameType: Int64) {
    validator.intersectEmptyPermittedSubtree(nameType)
    }

    public func addExcludedSubtree(subtree: GeneralSubtree) {
    validator.addExcludedSubtree(subtree)
    }

    public func toString(): String {
    return validator.toString()
    }

}