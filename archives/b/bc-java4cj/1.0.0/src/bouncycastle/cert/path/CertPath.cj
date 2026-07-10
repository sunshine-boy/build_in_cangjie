// CertPath.cj — 自动翻译
// 源: org.bouncycastle.cert.path.CertPath
// 模块: bouncycastle::cert::path

use bouncycastle::cert::X509CertificateHolder

class CertPath {

    public func getCertificates(): Array<X509CertificateHolder> {
    return copyArray(certificates)
    }

    public func validate(ruleSet: Array<CertPathValidation>): CertPathValidationResult {
    let context: CertPathValidationContext = new CertPathValidationContext(CertPathUtils.getCriticalExtensionsOIDs(certificates))
    var i = 0
    while (i != ruleSet.size) {
        var j = certificates.size - 1
        while (j >= 0) {
            try                {
                    context.setIsEndEntity(j == 0);
                    ruleSet[i].validate(context, certificates[j]);
                }
            catch (CertPathValidationException e)                {   // TODO: introduce object to hold (i and e)
                    return new CertPathValidationResult(context, j, i, e);
                }
            j--
        }
        i++
    }
    return CertPathValidationResult(context)
    }

    public func evaluate(ruleSet: Array<CertPathValidation>): CertPathValidationResult {
    let context: CertPathValidationContext = new CertPathValidationContext(CertPathUtils.getCriticalExtensionsOIDs(certificates))
    let builder: CertPathValidationResultBuilder = CertPathValidationResultBuilder(context)
    var i = 0
    while (i != ruleSet.size) {
        var j = certificates.size - 1
        while (j >= 0) {
            try                {
                    context.setIsEndEntity(j == 0);
                    ruleSet[i].validate(context, certificates[j]);
                }
            catch (CertPathValidationException e)                {
                   builder.addException(j, i, e);
                }
            j--
        }
        i++
    }
    return builder.build()
    }

    public func copyArray(array: Array<X509CertificateHolder>): Array<X509CertificateHolder> {
    let rv: Array<X509CertificateHolder> = Array<X509CertificateHolder>(array.size)
    Array::copyOf(array,  rv.size)
    return rv
    }

    public func length(): Int64 {
    return certificates.size
    }

}