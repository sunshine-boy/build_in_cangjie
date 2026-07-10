// Arrays.cj — 自动翻译
// 源: java.util.Arrays
// 模块: java::util

class Arrays {

    static public func fill(ret: Array<Int8>, v: Int8) {
    var i = 0
    while (i != ret.size) {
        ret[i] = v
        i++
    }
    }

    static public func equals(a: Array<Int8>, a2: Array<Int8>): Bool {
    if (a == a2) {
        return true
    }
    if (a == null || a2 == null) {
        return false
    }
    let length: Int64 = a.size
    if (a2.size != length) {
        return false
    }
    for (i in 0..length) {
        if (a[i] != a2[i]) {
            return false
        }
    }
    return true
    }

    static public func asList(a: Array<Any>): Array {
    return Array(a)
    }

    public func size(): Int64 {
    return a.size
    }

    public func toArray(): Array<Any> {
    let tmp: Array<Any> = Array<Any>(a.size)
    Array::copyOf(a,  tmp.size)
    return tmp
    }

    public func get(index: Int64): Any {
    return a[index]
    }

    public func set(index: Int64, element: Any): Any {
    let oldValue: Any = a[index]
    a[index] = element
    return oldValue
    }

    public func indexOf(o: Any): Int64 {
    if (o == null)            {
                for (int i = 0; i < a.size; i++)
                {
                    if (a[i] == null) {
        return i;
                    }
                }
    }
    else            {
                for (int i = 0; i < a.size; i++)
                {
                    if (o == a[i])
                    {
                        return i;
                    }
                }
            }
    return -1
    }

    public func contains(o: Any): Bool {
    return indexOf(o) != -1
    }

}