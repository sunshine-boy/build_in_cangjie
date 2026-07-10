// MultiCertStoreSpi.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.MultiCertStoreSpi
// 模块: bouncycastle::jce::provider

use bouncycastle::jce::MultiCertStoreParameters
use bouncycastle::jce::cert::CRLSelector
use bouncycastle::jce::cert::CertSelector
use bouncycastle::jce::cert::CertStore
use bouncycastle::jce::cert::CertStoreException
use bouncycastle::jce::cert::CertStoreParameters
use bouncycastle::jce::cert::CertStoreSpi
use std::collection
use std::security

class MultiCertStoreSpi {

    public func engineGetCertificates(certSelector: CertSelector): Collection {
    let searchAllStores: Bool = params.getSearchAllStores()
    let iter: Iterator = params.getCertStores().iterator()
    let allCerts: Array = (if(searchAllStores) { Array() } else { Collections.EMPTY_LIST })
    while (iter.hasNext())        {
            CertStore store = (CertStore)iter.next();
            Collection certs = store.getCertificates(certSelector);

            if (searchAllStores)
            {
                allCerts.appendAll(certs);
            }
            else if (!certs.size == 0) {
        return certs
        }
    }
    return allCerts
    }

    public func engineGetCRLs(crlSelector: CRLSelector): Collection {
    let searchAllStores: Bool = params.getSearchAllStores()
    let iter: Iterator = params.getCertStores().iterator()
    let allCRLs: Array = (if(searchAllStores) { Array() } else { Collections.EMPTY_LIST })
    while (iter.hasNext())        {
            CertStore store = (CertStore)iter.next();
            Collection crls = store.getCRLs(crlSelector);

            if (searchAllStores)
            {
                allCRLs.appendAll(crls);
            }
            else if (!crls.size == 0) {
        return crls
        }
    }
    return allCRLs
    }

}