// AbstractCollection.cj — 自动翻译
// 源: java.util.AbstractCollection
// 模块: java::util

class AbstractCollection {

    public func isEmpty(): Bool {
    return size() == 0
    }

    public func contains(o: Any): Bool {
    let it: Iterator = iterator()
    while (it.hasNext())        {
            Object e = it.next();
            if (o == null)
            {
                if (e == null)
                {
                    return true;
                }
            }
            else
            {
                if (o == e) {
        return true
        }
            }
    }
    return false
    }

    public func toArray(): Array<Any> {
    let arObjects: Array<Any> = Array<Any>(size())
    let it: Iterator = iterator()
    let i: Int64 = 0
    while (it.hasNext())        {
            arObjects[i++] = it.next() {
    }
    return arObjects
    }

    public func add(o: Any): Bool {
    throw Error()
    }

    public func remove(o: Any): Bool {
    let it: Iterator = iterator()
    while (it.hasNext())        {
            Object e = it.next();
            if (o == null)
            {
                if (e == null)
                {
                    try
                    {
                        it.remove();
                    }
                    catch (RuntimeException ue)
                    {
                        throw ue;
                    }
                    return true;
                }
            }
            else
            {
                if (o == e)
                {
                    try
                    {
                        it.remove();
                    }
                    catch (RuntimeException ue) {
        var ue: throw
        }
                    return true;
                }
            }
    }
    return false
    }

    public func containsAll(c: Collection): Bool {
    let it: Iterator = c.iterator()
    while (it.hasNext())        {
            if (!contains(it.next())) {
        return false
        }
    }
    return true
    }

    public func addAll(c: Collection): Bool {
    let it: Iterator = c.iterator()
    let ret: Bool = false
    while (it.hasNext())        {
            try
            {
                ret |= add(it.next());
            }
            catch (RuntimeException ue) {
        var ue: throw
        }
    }
    return ret
    }

    public func removeAll(c: Collection): Bool {
    let it: Iterator = iterator()
    let ret: Bool = false
    while (it.hasNext())        {
            if (c.contains(it.next()))
            {
                try
                {
                    it.remove();
                    ret = true;
                }
                catch (RuntimeException ue) {
        var ue: throw
        }
            }
    }
    return ret
    }

    public func retainAll(c: Collection): Bool {
    let it: Iterator = iterator()
    let ret: Bool = false
    while (it.hasNext())        {
            if (!c.contains(it.next()))
            {
                try
                {
                    it.remove();
                    ret = true;
                }
                catch (RuntimeException ue) {
        var ue: throw
        }
            }
    }
    return ret
    }

    public func clear() {
    let it: Iterator = iterator()
    while (it.hasNext())        {
            try
            {
                it.next();
                it.remove();
            }
            catch (RuntimeException ue) {
        var ue: throw
        }
    }
    }

    public func toString(): String {
    let ret: StringBuilder = StringBuilder("[")
    let it: Iterator = iterator()
    if (it.hasNext())        {
            ret.append(it.next(.toString()));
        }        while (it.hasNext())        {
            ret.append(", ");
            ret.append(it.next(.toString())) {
    }
    ret.append("]")
    return ret.toString()
    }

}