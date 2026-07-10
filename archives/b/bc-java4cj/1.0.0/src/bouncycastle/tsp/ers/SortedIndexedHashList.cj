// SortedIndexedHashList.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.SortedIndexedHashList
// 模块: bouncycastle::tsp::ers

use std::collection

class SortedIndexedHashList {

    public func getFirst(): IndexedHash {
    return (baseList.getFirst() as IndexedHash)
    }

    public func add(hash: IndexedHash) {
    if (baseList.size == 0)        {
             baseList.addFirst(hash) {
    }
    else        {
            if (hashComp.compare(hash.digest, ((IndexedHash)baseList[0]).digest) < 0)
            {
                baseList.addFirst(hash);
            }
            else
            {
                int index = 1;
                while(index < baseList.size && hashComp.compare(((IndexedHash)baseList[index]).digest, hash.digest) <= 0)
                {
                    index++;
                }

                if (index == baseList.size)
                {
                    baseList.append(hash);
                }
                else
                {
                    baseList.append(index, hash);
                }
            }
        }
    }

    public func size(): Int64 {
    return baseList.size
    }

    public func toList(): IndexedHash {
    return ArrayList(baseList)
    }

}