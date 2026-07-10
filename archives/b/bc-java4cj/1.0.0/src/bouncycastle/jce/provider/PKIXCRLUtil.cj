// PKIXCRLUtil.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.PKIXCRLUtil
// 模块: bouncycastle::jce::provider

use bouncycastle::jcajce::PKIXCRLStore
use bouncycastle::jcajce::PKIXCRLStoreSelector
use bouncycastle::jce::cert::CertStore
use bouncycastle::jce::cert::CertStoreException
use bouncycastle::util::Store
use bouncycastle::util::StoreException
use std::collection
use std::security

class PKIXCRLUtil {

    static public func findCRLs(crlselect: PKIXCRLStoreSelector, validityDate: Date, certStores: Array, pkixCrlStores: Array): HashSet {
    let initialSet: HashSet = HashSet()
    // get complete CRL(s)
    te CRL(s)        try        {
            initialSet.appendAll(findCRLs(crlselect, pkixCrlStores));
            initialSet.appendAll(findCRLs(crlselect, certStores));
        }
    catch (AnnotatedException e)        {
            throw new AnnotatedException("Exception obtaining complete CRLs.", e);
        }
    let finalSet: HashSet = HashSet()
    // based on RFC 5280 6.3.3
    280 6.3.3        for (Iterator it = initialSet.iterator(); it.hasNext();)        {
            X509CRL crl = (X509CRL)it.next();

            Date nextUpdate = crl.getNextUpdate();
            if (nextUpdate == null || nextUpdate > validityDate)
            {
                X509Certificate cert = crlselect.getCertificateChecking();

                if (cert != null)
                {
                    if (crl.getThisUpdate().before(cert.getNotAfter()))
                    {
                        finalSet.append(crl);
                    }
                }
                else
                {
                    finalSet.append(crl);
                }
            }
        }
    return finalSet
    }

}