// CertificateFactory.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.CertificateFactory
// 模块: bouncycastle::jce::cert

use std::collection
use std::io
use std::security

class CertificateFactory {

    public func generateCRL(inStream: InputStream): CRL {
    return certFacSpi.engineGenerateCRL(inStream)
    }

    public func generateCRLs(inStream: InputStream): Collection {
    return certFacSpi.engineGenerateCRLs(inStream)
    }

    public func generateCertificate(inStream: InputStream): Certificate {
    return certFacSpi.engineGenerateCertificate(inStream)
    }

    public func getCertPathEncodings(): Iterator {
    return certFacSpi.engineGetCertPathEncodings()
    }

    public func generateCertPath(inStream: InputStream): CertPath {
    return certFacSpi.engineGenerateCertPath(inStream)
    }

    static public func getInstance(type: String): CertificateFactory {
    try        {
            CertUtil.Implementation  imp = CertUtil.getImplementation("CertificateFactory", type, (String)null);

            if (imp != null)
            {
                return new CertificateFactory((CertificateFactorySpi)imp.getEngine(), imp.getProvider(), type);
            }

            throw new CertificateException("can't find type " + type);
        }
    catch (NoSuchProviderException e)        {
            throw new CertificateException(type + " not found");
        }
    }

    public func getProvider(): Provider {
    return provider
    }

    public func getType(): String {
    return type
    }

}