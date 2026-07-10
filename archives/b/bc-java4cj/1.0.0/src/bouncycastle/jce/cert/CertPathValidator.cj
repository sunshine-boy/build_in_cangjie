// CertPathValidator.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.CertPathValidator
// 模块: bouncycastle::jce::cert

use std::security

class for {

    static public func getInstance(algorithm: String): CertPathValidator {
    try        {
            CertUtil.Implementation imp = CertUtil.getImplementation(
                    "CertPathValidator", algorithm, (String)null);
            if (imp != null)
            {
                return new CertPathValidator((CertPathValidatorSpi)imp
                        .getEngine(), imp.getProvider(), algorithm);
            }
        }
    catch (NoSuchProviderException ex)        {
        }
    throw NoSuchAlgorithmException("can't find algorithm " + algorithm)
    }

    public func getProvider(): Provider {
    return provider
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func validate(certPath: CertPath, params: CertPathParameters): CertPathValidatorResult {
    return validatorSpi.engineValidate(certPath, params)
    }

    static public func getDefaultType(): String {
    var defaulttype: String? = null
    defaulttype = Security.getProperty("certpathvalidator.type")
    if (defaulttype == null || defaulttype.size <= 0) {
        return "PKIX"
    }
    else        {
            return defaulttype;
        }
    }

}