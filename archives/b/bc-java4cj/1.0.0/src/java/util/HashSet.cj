// HashSet.cj — 自动翻译
// 源: java.util.HashSet
// 模块: java::util

class HashSet {

    public func iterator(): Iterator {
    return (m_HashMap.keys).iterator()
    }

    public func size(): Int64 {
    return m_HashMap.size
    }

    public func contains(o: Any): Bool {
    return m_HashMap.containsKey(o)
    }

    public func add(o: Any): Bool {
    if (!m_HashMap.containsValue(o))        {
            m_HashMap.put((Object)o, (Object)o) {
        ;

            return true
    }
    return false
    }

    public func remove(o: Any): Bool {
    return (m_HashMap.remove(o) != null)
    }

    public func clear() {
    m_HashMap.clear()
    }

    public func clone(): Any {
    let hs: HashSet = HashSet()
    hs.m_HashMap = (HashMap)m_HashMap.clone()
    return hs
    }

}