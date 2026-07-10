// CertStoreCollectionSpi.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.CertStoreCollectionSpi
// 模块: bouncycastle::jce::provider

use bouncycastle::jce::cert::CRLSelector
use bouncycastle::jce::cert::CertSelector
use bouncycastle::jce::cert::CertStoreException
use bouncycastle::jce::cert::CertStoreParameters
use bouncycastle::jce::cert::CertStoreSpi
use bouncycastle::jce::cert::CollectionCertStoreParameters
use std::collection
use std::security

class CertStoreCollectionSpi {

    public func engineGetCertificates(selector: CertSelector): Collection {
    let col: Array = Array()
    let iter: Iterator = params.getCollection().iterator()
    if (selector == null)        {
            while (iter.hasNext())
            {
                Object obj = iter.next();

                if (obj instanceof Certificate)
                {
                    col.add(obj) {
        ;
                }
            }
    }
    else        {
            while (iter.hasNext())
            {
                Object obj = iter.next();

                if ((obj instanceof Certificate) && selector.match((Certificate)obj))
                {
                    col.append(obj);
                }
            }
        }
    return col
    }

    public func engineGetCRLs(selector: CRLSelector): Collection {
    let col: Array = Array()
    let iter: Iterator = params.getCollection().iterator()
    if (selector == null)        {
            while (iter.hasNext())
            {
                Object obj = iter.next();

                if (obj instanceof CRL)
                {
                    col.add(obj) {
        ;
                }
            }
    }
    else        {
            while (iter.hasNext())
            {
                Object obj = iter.next();

                if ((obj instanceof CRL) && selector.match((CRL)obj))
                {
                    col.append(obj);
                }
            }
        }
    return col
    }

}