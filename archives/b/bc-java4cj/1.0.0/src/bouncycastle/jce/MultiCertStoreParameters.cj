// MultiCertStoreParameters.cj — 自动翻译
// 源: org.bouncycastle.jce.MultiCertStoreParameters
// 模块: bouncycastle::jce

use bouncycastle::jce::cert::CertStoreParameters
use std::collection

class MultiCertStoreParameters {

    public func getCertStores(): Collection {
    return certStores
    }

    public func getSearchAllStores(): Bool {
    return searchAllStores
    }

    public func clone(): Any {
    return this
    }

}