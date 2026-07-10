// CertPathBuilder.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.CertPathBuilder
// 模块: bouncycastle::jce::cert

use std::security

class for {

    static public func getInstance(algorithm: String): CertPathBuilder {
    try        {
            CertUtil.Implementation imp = CertUtil.getImplementation(
                    "CertPathBuilder", algorithm, (String)null);
            if (imp != null)
            {
                return new CertPathBuilder((CertPathBuilderSpi)imp.getEngine(),
                        imp.getProvider(), algorithm);
            }
        }
    catch (NoSuchProviderException ex)        {
        }
    throw NoSuchAlgorithmException("can't find type " + algorithm)
    }

    public func getProvider(): Provider {
    return provider
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func build(params: CertPathParameters): CertPathBuilderResult {
    return builderSpi.engineBuild(params)
    }

    static public func getDefaultType(): String {
    var defaulttype: String? = null
    defaulttype = Security.getProperty("certpathbuilder.type")
    if (defaulttype == null || defaulttype.size <= 0) {
        return "PKIX"
    }
    else        {
            return defaulttype;
        }
    }

}