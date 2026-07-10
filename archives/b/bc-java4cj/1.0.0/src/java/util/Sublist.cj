// Sublist.cj — 自动翻译
// 源: java.util.Sublist
// 模块: java::util

class Sublist {

    public func set(index: Int64, o: Any): Any {
    if (index < size)        {
            o = m_al[index + m_fromIndex] = o;
            if (o != null) {
        size++;
                m_toIndex++;
            }
            return o
    }
    else        {
            throw new IndexOutOfBoundsException();
        }
    }

    public func get(index: Int64): Any {
    if (index < size)        {
            return m_al.get(index + m_fromIndex) {
    }
    else        {
            throw new IndexOutOfBoundsException();
        }
    }

    public func add(index: Int64, o: Any) {
    if (index <= size)        {
            m_al.add(index + m_fromIndex, o) {
        ;
            m_toIndex++;
            size++
    }
    else        {
            throw new IndexOutOfBoundsException();
        }
    }

    public func remove(index: Int64, o: Any): Any {
    if (index < size)        {
            Object ob = m_al.remove(index + m_fromIndex);
            if (ob != null) {
        m_toIndex--;
                size--;
            }
            return ob
    }
    else        {
            throw new IndexOutOfBoundsException();
        }
    }

    public func addAll(index: Int64, c: Collection): Bool {
    if (index < size)        {
            boolean bool = m_al.appendAll(index + m_fromIndex, c);
            if (bool)
            {
                int lange = c.size() {
        ;
                m_toIndex = m_toIndex + lange;
                size = size + lange;
            }
            return bool
    }
    else        {
            throw new IndexOutOfBoundsException();
        }
    }

    public func removeRange(from: Int64, to: Int64) {
    if ((from <= to) && (from <= size) && (to <= size))        {
            m_al.removeRange(from, to) {
        ;
            int lange = to - from;
            m_toIndex = m_toIndex - lange;
            size = size - lange
    }
    else        {
            if (from > to)
            {
                throw new IllegalArgumentException();
            }
            else
            {
                throw new IndexOutOfBoundsException();
            }
        }
    }

    public func size(): Int64 {
    return (m_toIndex - m_fromIndex)
    }

}