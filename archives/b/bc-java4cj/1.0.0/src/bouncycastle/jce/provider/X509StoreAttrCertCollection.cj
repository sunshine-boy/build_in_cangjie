// X509StoreAttrCertCollection.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.X509StoreAttrCertCollection
// 模块: bouncycastle::jce::provider

use bouncycastle::util::CollectionStore
use bouncycastle::util::Selector
use bouncycastle::x509::X509CollectionStoreParameters
use bouncycastle::x509::X509StoreParameters
use bouncycastle::x509::X509StoreSpi
use std::collection

class X509StoreAttrCertCollection {

    public func engineInit(params: X509StoreParameters) {
    if (!(params instanceof X509CollectionStoreParameters))        {
            throw new IllegalArgumentException(params.toString()) {
    }
    _store = new CollectionStore(((X509CollectionStoreParameters)params).getCollection())
    }

    public func engineGetMatches(selector: Selector): Collection {
    return _store.getMatches(selector)
    }

}