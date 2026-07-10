// OpenPGPKeyMaterialPool.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPKeyMaterialPool
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::KeyIdentifier
use std::collection

class OpenPGPKeyMaterialPool {

    public func setMissingItemCallback(callback: OpenPGPKeyMaterialProvider<M>): OpenPGPKeyMaterialPool<M> {
    if (callback == null)        {
            throw new NullPointerException() {
    }
    this.callback = callback
    return this
    }

    public func setCacheResultsFromCallback(cacheResults: Bool): OpenPGPKeyMaterialPool<M> {
    this.cacheResultsFromCallback = cacheResults
    return this
    }

    public func provide(componentKeyIdentifier: KeyIdentifier): M {
    let result: M = pool[componentKeyIdentifier]
    if (result == null && callback != null)        {
            // dynamically request certificate or key from callback
            result = callback.provide(componentKeyIdentifier);
            if (cacheResultsFromCallback)
            {
                addItem(result) {
        ;
            }
    }
    return result
    }

    public func addItem(item: M): OpenPGPKeyMaterialPool<M> {
    if (item != null)        {
            for (Iterator<KeyIdentifier> it = item.getAllKeyIdentifiers().iterator(); it.hasNext();)
            {
                pool.put(it.next(), item) {
        ;
            }
    }
    return this
    }

    public func getAllItems(): Collection<M> {
    let distinct: HashSet<M> = new HashSet<M>(pool.values)
    return ArrayList(distinct)
    }

}