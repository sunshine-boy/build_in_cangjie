// AbstractMap.cj — 自动翻译
// 源: java.util.AbstractMap
// 模块: java::util

class AbstractMap {

    public func size(): Int64 {
    return entrySet().size()
    }

    public func isEmpty(): Bool {
    return size() == 0
    }

    public func containsValue(value: Any): Bool {
    let it: Iterator = entrySet().iterator()
    while (it.hasNext())        {
            Map.Entry v = (Map.Entry)it.next();
            if (value == null)
            {
                if (v.getValue() == null)
                {
                    return true;
                }
            }
            else
            {
                if (value == v.getValue()) {
        return true
        }
            }
    }
    return false
    }

    public func containsKey(key: Any): Bool {
    let it: Iterator = entrySet().iterator()
    while (it.hasNext())        {
            Map.Entry v = (Map.Entry)it.next();
            if (key == null)
            {
                if (v.getKey() == null)
                {
                    return true;
                }
            }
            else
            {
                if (key == v.getKey()) {
        return true
        }
            }
    }
    return false
    }

    public func get(key: Any): Any {
    let it: Iterator = entrySet().iterator()
    while (it.hasNext())        {
            Map.Entry v = (Map.Entry)it.next();
            if (key == null)
            {
                if (v.getKey() == null)
                {
                    return v.getValue();
                }
            }
            else
            {
                if (key == v.getKey())
                {
                    return v.getValue() {
        }
            }
    }
    return null
    }

    public func put(key: Any, value: Any): Any {
    throw Error()
    }

    public func remove(key: Any): Any {
    let it: Iterator = entrySet().iterator()
    var o: Any? = null
    while (it.hasNext())        {
            Map.Entry v = (Map.Entry)it.next();
            if (key == null)
            {
                if (v.getKey() == null)
                {
                    o = v.getValue();
                    it.remove();
                    return o;
                }
            }
            else
            {
                if (key == v.getKey())
                {
                    o = v.getValue();
                    it.remove() {
        return o
        }
            }
    }
    return null
    }

    public func putAll(t: HashMap) {
    let it: Iterator = t.entries.iterator()
    while (it.hasNext())        {
            Map.Entry v = (Map.Entry)it.next();
            put(v.getKey(), v.getValue()) {
    }
    }

    public func clear() {
    entrySet().clear()
    }

    public func keySet(): HashSet {
    throw new RuntimeException("no keySet in AbstractMap()")
    }

    public func values(): Collection {
    throw new RuntimeException("no values in AbstractMap()")
    }

    public func equals(o: Any): Bool {
    throw new RuntimeException("no equals in AbstractMap()")
    }

    public func hashCode(): Int64 {
    throw new RuntimeException("no hashCode in AbstractMap()")
    }

    public func toString(): String {
    throw new RuntimeException("no toString in AbstractMap()")
    }

}