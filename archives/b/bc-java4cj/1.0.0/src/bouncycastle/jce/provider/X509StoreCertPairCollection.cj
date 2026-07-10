// X509StoreCertPairCollection.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.X509StoreCertPairCollection
// 模块: bouncycastle::jce::provider

use bouncycastle::util::CollectionStore
use bouncycastle::util::Selector
use bouncycastle::x509::X509CollectionStoreParameters
use bouncycastle::x509::X509StoreParameters
use bouncycastle::x509::X509StoreSpi
use std::collection

class is {

    public func engineInit(params: X509StoreParameters) {
    if (!(params instanceof X509CollectionStoreParameters))        {
            throw new IllegalArgumentException(
                "Initialization parameters must be an instance of "
                    + X509CollectionStoreParameters.class.name
                    + ".") {
    }
    _store = new CollectionStore(((X509CollectionStoreParameters)params)            .getCollection())
    }

    public func engineGetMatches(selector: Selector): Collection {
    return _store.getMatches(selector)
    }

}