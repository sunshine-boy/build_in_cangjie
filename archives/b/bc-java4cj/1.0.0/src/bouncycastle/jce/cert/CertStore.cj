// CertStore.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.CertStore
// 模块: bouncycastle::jce::cert

use std::collection
use std::security

class for {

    public func getCertificates(selector: CertSelector): Collection {
    return storeSpi.engineGetCertificates(selector)
    }

    public func getCRLs(selector: CRLSelector): Collection {
    return storeSpi.engineGetCRLs(selector)
    }

    static public func getInstance(type: String, params: CertStoreParameters): CertStore {
    try        {
            CertUtil.Implementation imp = CertUtil.getImplementation(
                    "CertStore", type, (String)null,
                    new Class[] { CertStoreParameters.class },
                    new Object[] { params });
            if (imp != null)
            {
                return new CertStore((CertStoreSpi)imp.getEngine(), imp
                        .getProvider(), type, params);
            }
        }
    catch (NoSuchProviderException ex)        {
        }
    throw NoSuchAlgorithmException("can't find type " + type)
    }

    public func getCertStoreParameters(): CertStoreParameters {
    return params
    }

    public func getType(): String {
    return type
    }

    public func getProvider(): Provider {
    return provider
    }

    static public func getDefaultType(): String {
    var defaulttype: String? = null
    defaulttype = Security.getProperty("certstore.type")
    if (defaulttype == null || defaulttype.size <= 0) {
        return "LDAP"
    }
    else        {
            return defaulttype;
        }
    }

}