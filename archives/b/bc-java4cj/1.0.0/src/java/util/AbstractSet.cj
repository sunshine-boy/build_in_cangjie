// AbstractSet.cj — 自动翻译
// 源: java.util.AbstractSet
// 模块: java::util

class AbstractSet {

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null) {
        return false
    }
    if (!(o instanceof Set)) {
        return false
    }
    if (((Set)o).size() != size()) {
        return false
    }
    return containsAll((Collection)o)
    }

    public func hashCode(): Int64 {
    let hashCode: Int64 = 0
    let it: Iterator = iterator()
    while (it.hasNext())        {
            Object o = it.next();
            if (o != null)
            {
                hashCode += o.hashCode() {
        }
    }
    return hashCode
    }

}