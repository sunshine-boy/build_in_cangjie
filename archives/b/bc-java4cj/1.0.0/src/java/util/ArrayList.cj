// ArrayList.cj — 自动翻译
// 源: java.util.ArrayList
// 模块: java::util

class ArrayList {

    public func trimToSize() {
    m_Vector.trimToSize()
    }

    public func ensureCapacity(minCapacity: Int64) {
    m_Vector.ensureCapacity(minCapacity)
    }

    public func size(): Int64 {
    return m_Vector.size
    }

    public func contains(elem: Any): Bool {
    return m_Vector.contains(elem)
    }

    public func indexOf(elem: Any): Int64 {
    return m_Vector.indexOf(elem)
    }

    public func lastIndexOf(elem: Any): Int64 {
    return m_Vector.lastIndexOf(elem)
    }

    public func clone(): Any {
    let al: Array = Array(this)
    return al
    }

    public func toArray(): Array<Any> {
    let o: Array<Any> = Array<Any>(m_Vector.size)
    m_Vector.copyInto(o)
    return o
    }

    public func get(index: Int64): Any {
    return m_Vector.elementAt(index)
    }

    public func set(index: Int64, elem: Any): Any {
    let o: Any = m_Vector.elementAt(index)
    m_Vector.setElementAt(elem,index)
    return o
    }

    public func add(o: Any): Bool {
    m_Vector.addElement(o)
    return true
    }

    public func remove(index: Int64): Any {
    let o: Any = m_Vector.elementAt(index)
    m_Vector.removeElementAt(index)
    return o
    }

    public func clear() {
    m_Vector.removeAllElements()
    }

}