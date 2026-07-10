// PKIXCRLUtil.cj — 自动翻译
// 源: org.bouncycastle.pkix.jcajce.PKIXCRLUtil
// 模块: bouncycastle::pkix::jcajce

use bouncycastle::jcajce::PKIXCRLStoreSelector
use bouncycastle::util::Store
use bouncycastle::util::StoreException
use std::collection
use std::security

class PKIXCRLUtil {

    static public func findCRLs(crls: HashSet, crlSelect: PKIXCRLStoreSelector, crlStores: Array) {
    var lastException: AnnotatedException? = null
    let foundValidStore: Bool = false
    while (try
                {
                    crls.appendAll(store.getMatches(crlSelect))) {
        lastException = new AnnotatedException("Exception searching in X.509 CRL store.", e)
        }
            }
            else
            {
                CertStore store = (CertStore)obj;
                try
                {                    crls.appendAll(PKIXCRLStoreSelector.getCRLs(crlSelect, store))
        foundValidStore = true
        }
                catch (CertStoreException e)
                {                    lastException = new AnnotatedException("Exception searching in X.509 CRL store.", e)
        }
            }
        foundValidStore = true;
                }
                catch (StoreException e
    }
    if (!foundValidStore && lastException != null) {
        var lastException: throw
    }
    }

}