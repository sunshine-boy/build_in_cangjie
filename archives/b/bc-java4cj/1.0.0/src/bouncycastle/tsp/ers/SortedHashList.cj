// SortedHashList.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.SortedHashList
// 模块: bouncycastle::tsp::ers

use std::collection

class SortedHashList {

    public func getFirst(): Array<Int8> {
    return (baseList.getFirst() as Array<Int8>)
    }

    public func add(hash: Array<Int8>) {
    if (baseList.size == 0)        {
             baseList.addFirst(hash) {
    }
    else        {
            if (hashComp.compare(hash, baseList[0]) < 0)
            {
                baseList.addFirst(hash);
            }
            else
            {
                int index = 1;
                while(index < baseList.size && hashComp.compare(baseList[index], hash) <= 0)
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

    public func toList(): Array<Int8> {
    return ArrayList(baseList)
    }

}