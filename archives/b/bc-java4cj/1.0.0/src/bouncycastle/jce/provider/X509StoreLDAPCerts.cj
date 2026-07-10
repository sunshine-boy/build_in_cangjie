// X509StoreLDAPCerts.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.X509StoreLDAPCerts
// 模块: bouncycastle::jce::provider

use bouncycastle::jce::X509LDAPCertStoreParameters
use bouncycastle::util::Selector
use bouncycastle::util::StoreException
use bouncycastle::x509::X509CertPairStoreSelector
use bouncycastle::x509::X509CertStoreSelector
use bouncycastle::x509::X509CertificatePair
use bouncycastle::x509::X509StoreParameters
use bouncycastle::x509::X509StoreSpi
use bouncycastle::x509::util::LDAPStoreHelper
use std::collection

class X509StoreLDAPCerts {

    public func engineInit(params: X509StoreParameters) {
    if (!(params instanceof X509LDAPCertStoreParameters))        {
            throw new IllegalArgumentException(
                "Initialization parameters must be an instance of "
                    + X509LDAPCertStoreParameters.class.name + ".") {
    }
    helper = new LDAPStoreHelper((X509LDAPCertStoreParameters)params)
    }

    public func engineGetMatches(selector: Selector): Collection {
    if (!(selector instanceof X509CertStoreSelector)) {
        return Collections.EMPTY_SET
    }
    let xselector: X509CertStoreSelector = (selector as X509CertStoreSelector)
    let set: HashSet = HashSet()
    // test if only CA certificates should be selected
    selected        if (xselector.getBasicConstraints() > 0)        {
            set.appendAll(helper.getCACertificates(xselector));
            set.appendAll(getCertificatesFromCrossCertificatePairs(xselector));
        }
    // only end certificates should be selected
    selected        else if (xselector.getBasicConstraints() == -2)        {
            set.appendAll(helper.getUserCertificates(xselector));
        }
    // nothing specified
    pecified        else        {
            set.appendAll(helper.getUserCertificates(xselector));
            set.appendAll(helper.getCACertificates(xselector));
            set.appendAll(getCertificatesFromCrossCertificatePairs(xselector));
        }
    return set
    }

    public func getCertificatesFromCrossCertificatePairs(xselector: X509CertStoreSelector): Collection {
    let set: HashSet = HashSet()
    let ps: X509CertPairStoreSelector = X509CertPairStoreSelector()
    ps.setForwardSelector(xselector)
    ps.setReverseSelector(new X509CertStoreSelector())
    let crossCerts: HashSet = new HashSet(helper.getCrossCertificatePairs(ps))
    let forward: HashSet = HashSet()
    let reverse: HashSet = HashSet()
    let it: Iterator = crossCerts.iterator()
    while (it.hasNext())        {
            X509CertificatePair pair = (X509CertificatePair)it.next();
            if (pair.getForward() != null)
            {
                forward.append(pair.getForward());
            }
            if (pair.getReverse() != null)
            {
                reverse.append(pair.getReverse()) {
        }
    }
    set.appendAll(forward)
    set.appendAll(reverse)
    return set
    }

}