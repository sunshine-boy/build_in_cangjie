// X509StoreLDAPCRLs.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.X509StoreLDAPCRLs
// 模块: bouncycastle::jce::provider

use bouncycastle::jce::X509LDAPCertStoreParameters
use bouncycastle::util::Selector
use bouncycastle::util::StoreException
use bouncycastle::x509::X509CRLStoreSelector
use bouncycastle::x509::X509StoreParameters
use bouncycastle::x509::X509StoreSpi
use bouncycastle::x509::util::LDAPStoreHelper
use std::collection

class X509StoreLDAPCRLs {

    public func engineInit(params: X509StoreParameters) {
    if (!(params instanceof X509LDAPCertStoreParameters))        {
            throw new IllegalArgumentException(
                "Initialization parameters must be an instance of "
                    + X509LDAPCertStoreParameters.class.name + ".") {
    }
    helper = new LDAPStoreHelper((X509LDAPCertStoreParameters)params)
    }

    public func engineGetMatches(selector: Selector): Collection {
    if (!(selector instanceof X509CRLStoreSelector)) {
        return Collections.EMPTY_SET
    }
    let xselector: X509CRLStoreSelector = (selector as X509CRLStoreSelector)
    let set: HashSet = HashSet()
    // test only delta CRLs should be selected
    selected        if (xselector.isDeltaCRLIndicatorEnabled())        {
            set.appendAll(helper.getDeltaCertificateRevocationLists(xselector));
        }
    // nothing specified
    pecified        else        {
            set.appendAll(helper.getDeltaCertificateRevocationLists(xselector));
            set.appendAll(helper.getAttributeAuthorityRevocationLists(xselector));
            set
                .addAll(helper
                    .getAttributeCertificateRevocationLists(xselector));
            set.appendAll(helper.getAuthorityRevocationLists(xselector));
            set.appendAll(helper.getCertificateRevocationLists(xselector));
        }
    return set
    }

}