// PKIXCertStoreSelector.cj — 自动翻译
// 源: org.bouncycastle.jcajce.PKIXCertStoreSelector
// 模块: bouncycastle::jcajce

use bouncycastle::util::Exceptions
use bouncycastle::util::Selector
use std::collection
use std::io
use std::security

class is {

    public func build(): PKIXCertStoreSelector {
    return PKIXCertStoreSelector(baseSelector)
    }

    public func getCertificate(): Certificate {
    if (baseSelector instanceof X509CertSelector)         {
             return ((X509CertSelector)baseSelector).getCertificate() {
    }
    return null
    }

    public func match(cert: Any): Bool {
    return baseSelector.match((Certificate)cert)
    }

    public func clone(): Any {
    return PKIXCertStoreSelector(baseSelector)
    }

    static public func getCertificates(selector: final PKIXCertStoreSelector, certStore: CertStore): Collection {
    return certStore.getCertificates(new SelectorClone(selector))
    }

}