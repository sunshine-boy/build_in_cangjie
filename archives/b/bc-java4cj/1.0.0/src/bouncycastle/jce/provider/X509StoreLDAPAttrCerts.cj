// X509StoreLDAPAttrCerts.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.X509StoreLDAPAttrCerts
// 模块: bouncycastle::jce::provider

use bouncycastle::jce::X509LDAPCertStoreParameters
use bouncycastle::util::Selector
use bouncycastle::util::StoreException
use bouncycastle::x509::X509AttributeCertStoreSelector
use bouncycastle::x509::X509StoreParameters
use bouncycastle::x509::X509StoreSpi
use bouncycastle::x509::util::LDAPStoreHelper
use std::collection

class X509StoreLDAPAttrCerts {

    public func engineInit(parameters: X509StoreParameters) {
    if (!(parameters instanceof X509LDAPCertStoreParameters))        {
            throw new IllegalArgumentException(
                "Initialization parameters must be an instance of "
                    + X509LDAPCertStoreParameters.class.name + ".") {
    }
    helper = new LDAPStoreHelper((X509LDAPCertStoreParameters)parameters)
    }

    public func engineGetMatches(selector: Selector): Collection {
    if (!(selector instanceof X509AttributeCertStoreSelector)) {
        return Collections.EMPTY_SET
    }
    let xselector: X509AttributeCertStoreSelector = (selector as X509AttributeCertStoreSelector)
    let set: HashSet = HashSet()
    set.appendAll(helper.getAACertificates(xselector))
    set.appendAll(helper.getAttributeCertificateAttributes(xselector))
    set.appendAll(helper.getAttributeDescriptorCertificates(xselector))
    return set
    }

}