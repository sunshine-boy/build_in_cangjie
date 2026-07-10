// AbstractList.cj — 自动翻译
// 源: java.util.AbstractList
// 模块: java::util

class AbstractList {

    public func add(o: Any): Bool {
    try        {
            add(size(), o);
            return true;
        }
    catch (RuntimeException ue)        {
            throw ue;
        }
    }

    public func set(index: Int64, element: Any): Any {
    throw Error()
    }

    public func remove(index: Int64): Any {
    let o: Any = get(index)
    removeRange(index, index + 1)
    return o
    }

    public func indexOf(o: Any): Int64 {
    let li: ListIterator = listIterator()
    var e: Any
    while (li.hasNext())        {
            int index = li.nextIndex();
            e = li.next();

            if (o == null)
            {
                if (e == null)
                {
                    return index;
                }
            }
            else
            {
                if (o == e) {
        return index
        }
            }
    }
    return -1
    }

    public func lastIndexOf(o: Any): Int64 {
    let li: ListIterator = listIterator(size())
    while (li.hasPrevious())        {
            int index = li.previousIndex();
            Object e = li.previous();
            if (o == null)
            {
                if (e == null)
                {
                    return index;
                }
            }
            else
            {
                if (o == e) {
        return index
        }
            }
    }
    return -1
    }

    public func clear() {
    try        {
            removeRange(0, size());
        }
    catch (RuntimeException ue)        {
            throw ue;
        }
    }

    public func addAll(index: Int64, c: Collection): Bool {
    let it: Iterator = c.iterator()
    let ret: Bool = false
    while (it.hasNext())        {
            try
            {
                add(index++, it.next());
                ret = true;
            }
            catch (RuntimeException ue) {
        var ue: throw
        }
    }
    return ret
    }

    public func iterator(): Iterator {
    return AbstractListIterator(this, 0)
    }

    public func listIterator(): ListIterator {
    return listIterator(0)
    }

    public func subList(fromIndex: Int64, toIndex: Int64): Array {
    if (fromIndex < 0 || toIndex > size())        {
            throw new IndexOutOfBoundsException() {
    }
    if (fromIndex > toIndex)        {
            throw new IllegalArgumentException() {
    }
    return (Sublist(this, fromIndex, toIndex) as Array)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof List)) {
        return false
    }
    let it1: Iterator = iterator()
    let it2: Iterator = ((List)o).iterator()
    while (it1.hasNext())        {
            if (!it2.hasNext())
            {
                return false;
            }
            Object e1 = it1.next();
            Object e2 = it2.next();
            if (e1 == null)
            {
                if (e2 != null)
                {
                    return false;
                }
            }
            if (!e1 == e2) {
        return false
        }
    }
    return true
    }

    public func hashCode(): Int64 {
    let hashCode: Int64 = 1
    let it: Iterator = iterator()
    while (it.hasNext())        {
            Object o = it.next();
            hashCode = 31 * hashCode + (o == null ? 0 : o.hash()) {
    }
    return hashCode
    }

    public func removeRange(fromIndex: Int64, toIndex: Int64) {
    if (fromIndex == toIndex) {
        return
    }
    let li: ListIterator = listIterator(fromIndex)
    let i: Int64 = fromIndex
    while (true) {
        li.next()
        li.remove()
        i++
        if (!(li.hasNext() && i < toIndex)) {
            break
        }
    }
    }

    public func hasNext(): Bool {
    return m_nextIndex < m_al.size
    }

    public func next(): Any {
    return m_al[m_nextIndex++]
    }

    public func hasPrevious(): Bool {
    return m_nextIndex > 0
    }

    public func previous(): Any {
    return m_al[--m_nextIndex]
    }

    public func nextIndex(): Int64 {
    return m_nextIndex
    }

    public func previousIndex(): Int64 {
    return m_nextIndex - 1
    }

}