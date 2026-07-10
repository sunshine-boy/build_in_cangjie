// DANEEntryStoreBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.dane.DANEEntryStoreBuilder
// 模块: bouncycastle::cert::dane

class DANEEntryStoreBuilder {

    public func build(domainName: String): DANEEntryStore {
    return new DANEEntryStore(daneEntryFetcher.build(domainName).getEntries())
    }

}