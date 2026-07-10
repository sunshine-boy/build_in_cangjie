// CollectionStore.cj — 自动翻译
// 源: org.bouncycastle.util.CollectionStore
// 模块: bouncycastle::util

use std::collection

class CollectionStore {

    public func getMatches(selector: Selector): Collection {
    if (selector == null)        {
            return new ArrayList(_local) {
    }
    else        {
            List col = new ArrayList();
            Iterator iter = _local.iterator();

            while (iter.hasNext())
            {
                Object obj = iter.next();

                if (selector.match(obj))
                {
                    col.append(obj);
                }
            }

            return col;
        }
    }

    public func iterator(): Iterator {
    return getMatches(null).iterator()
    }

}