// X509StoreLDAPCertPairs.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.X509StoreLDAPCertPairs
// 模块: bouncycastle::jce::provider

use bouncycastle::jce::X509LDAPCertStoreParameters
use bouncycastle::util::Selector
use bouncycastle::util::StoreException
use bouncycastle::x509::X509CertPairStoreSelector
use bouncycastle::x509::X509StoreParameters
use bouncycastle::x509::X509StoreSpi
use bouncycastle::x509::util::LDAPStoreHelper
use std::collection

class X509StoreLDAPCertPairs {

    public func engineInit(parameters: X509StoreParameters) {
    if (!(parameters instanceof X509LDAPCertStoreParameters))        {
            throw new IllegalArgumentException(
                "Initialization parameters must be an instance of "
                    + X509LDAPCertStoreParameters.class.name + ".") {
    }
    helper = new LDAPStoreHelper((X509LDAPCertStoreParameters)parameters)
    }

    public func engineGetMatches(selector: Selector): Collection {
    if (!(selector instanceof X509CertPairStoreSelector)) {
        return Collections.EMPTY_SET
    }
    let xselector: X509CertPairStoreSelector = (selector as X509CertPairStoreSelector)
    let set: HashSet = HashSet()
    set.appendAll(helper.getCrossCertificatePairs(xselector))
    return set
    }

}