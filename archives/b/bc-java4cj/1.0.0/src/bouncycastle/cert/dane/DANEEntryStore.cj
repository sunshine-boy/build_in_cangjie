// DANEEntryStore.cj — 自动翻译
// 源: org.bouncycastle.cert.dane.DANEEntryStore
// 模块: bouncycastle::cert::dane

use bouncycastle::util::CollectionStore
use bouncycastle::util::Selector
use bouncycastle::util::Store
use bouncycastle::util::StoreException
use std::collection

class DANEEntryStore {

    public func getMatches(selector: Selector): Collection {
    if (selector == null)        {
            return entries.values() {
    }
    let results: Array = Array()
    var it = entries.values.iterator()
    while (it.hasNext()) {
        if (selector.match(next))            {
                results.add(next) {
        }
        )        {
            Object next = it.next(
    }
    return Collections.unmodifiableList(results)
    }

    public func toCertificateStore(): Store {
    let col: Collection = this.getMatches(null)
    let certColl: Array = new ArrayList(col.size)
    var it = col.iterator()
    while (it.hasNext()) {
        it.next()
        certColl.append(entry.getCertificate())
        )        {
            DANEEntry entry = (DANEEntry
    }
    return CollectionStore(certColl)
    }

}