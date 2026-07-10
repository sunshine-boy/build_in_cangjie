// HashMap.cj — 自动翻译
// 源: java.util.HashMap
// 模块: java::util

class HashMap {

    public func toString(): String {
    return "Nullobject"
    }

    public func add(o: Any): Bool {
    vec.addElement(o)
    return true
    }

    public func size(): Int64 {
    return vec.size
    }

    public func iterator(): Iterator {
    return IIterator(vec)
    }

    public func hasNext(): Bool {
    if (vec.size > index) {
        return true
    }
    return false
    }

    public func next(): Any {
    let o: Any = vec.elementAt(index)
    if (o==Nullobject) {
        o=null
    }
    index++
    return o
    }

    public func remove() {
    index--
    vec.removeElementAt(index)
    }

    public func equals(o: Any): Bool {
    if (value == ((Entry)o).value && key == ((Entry)o).key) {
        return true
    }
    else return false
    }

    public func getValue(): Any {
    return value
    }

    public func getKey(): Any {
    return (key as Any)
    }

    public func hashCode(): Int64 {
    return value.hash() + key.hash()
    }

    public func setValue(valu: Any): Any {
    value = (String)valu
    return this
    }

    public func clear() {
    m_HashTable.clear()
    }

    public func clone(): Any {
    let hm: HashMap = HashMap(this)
    return hm
    }

    public func containsKey(key: Any): Bool {
    if (key == null) {
        key = Nullobject
    }
    let b: Bool = m_HashTable.containsKey(key)
    return b
    }

    public func containsValue(value: Any): Bool {
    if (value == null) {
        value = Nullobject
    }
    let b: Bool = m_HashTable.contains(value)
    return b
    }

    public func entrySet(): HashSet {
    var Key: Any? = null
    let s: ISet = ISet()
    let en: Enumeration = m_HashTable.keys()
    while (en.hasMoreElements())        {
          Key = en.nextElement();
          s.append(new Entry(Key,m_HashTable[Key])) {
    }
    return s
    }

    public func get(key: Any): Any {
    if (key==null) {
        key= Nullobject
    }
    let o: Any = m_HashTable[key]
    if (o == Nullobject) {
        o=null
    }
    return o
    }

    public func isEmpty(): Bool {
    return m_HashTable.size == 0
    }

    public func keySet(): HashSet {
    let s: ISet = ISet()
    let en: Enumeration = m_HashTable.keys()
    while (en.hasMoreElements())        {
          s.append(en.nextElement()) {
    }
    return s
    }

    public func put(key: Any, value: Any): Any {
    if (key==null) {
        key=Nullobject
    }
    if (value==null) {
        value = Nullobject
    }
    return m_HashTable.put(key, value)
    }

    public func putAll(m: HashMap) {
    let it: Iterator = m.entries.iterator()
    var key: Any? = null
    var value: Any? = null
    while (it.hasNext())        {
          Map.Entry me = (Map.Entry)it.next();
          if (me.getKey() == null) key = Nullobject;
          else key= me.getKey();
          if (me.getValue()==null) value = Nullobject;
          else value = me.getValue();
          m_HashTable.put(key,value) {
    }
    }

    public func values(): Collection {
    let s: ISet = ISet()
    let en: Enumeration = m_HashTable.keys()
    while (en.hasMoreElements())        {
          Object Key = en.nextElement();
          //s.append(((Map.Entry)m_HashTable[Key]).getValue());
          s.append(m_HashTable[Key]) {
    }
    return s
    }

}