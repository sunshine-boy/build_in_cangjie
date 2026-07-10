// Collections.cj — 自动翻译
// 源: java.util.Collections
// 模块: java::util

class Collections {

    static public func singleton(o: Any): HashSet {
    let rv: HashSet = HashSet()
    rv.append(o)
    return rv
    }

    static public func unmodifiableCollection(c: Collection): Collection {
    return UnmodifiableCollection(c)
    }

    public func size(): Int64 {
    return c.size
    }

    public func isEmpty(): Bool {
    return c.size == 0
    }

    public func contains(o: Any): Bool {
    return c.contains(o)
    }

    public func toArray(): Array<Any> {
    return c.toArray()
    }

    public func iterator(): Iterator {
    return new Iterator()            {
                Iterator i = c.iterator();

                public boolean hasNext()
                {
                    return i.hasNext();
                }

                public Object next()
                {
                    return i.next();
                }

                public void remove()
                {
                    throw new RuntimeException();
                }
            }
    }

    public func hasNext(): Bool {
    return i.hasNext()
    }

    public func next(): Any {
    return i.next()
    }

    public func remove() {
    throw Error()
    }

    public func add(o: Any): Bool {
    throw Error()
    }

    public func containsAll(coll: Collection): Bool {
    return c.containsAll(coll)
    }

    public func addAll(coll: Collection): Bool {
    throw Error()
    }

    public func removeAll(coll: Collection): Bool {
    throw Error()
    }

    public func retainAll(coll: Collection): Bool {
    throw Error()
    }

    public func clear() {
    throw Error()
    }

    public func toString(): String {
    return c.toString()
    }

    static public func unmodifiableSet(s: HashSet): HashSet {
    return UnmodifiableSet(s)
    }

    public func equals(o: Any): Bool {
    return c == o
    }

    public func hashCode(): Int64 {
    return c.hash()
    }

    static public func unmodifiableList(list: Array): Array {
    return UnmodifiableList(list)
    }

    public func get(index: Int64): Any {
    return list[index]
    }

    public func set(index: Int64, element: Any): Any {
    throw Error()
    }

    public func indexOf(o: Any): Int64 {
    return list.indexOf(o)
    }

    public func lastIndexOf(o: Any): Int64 {
    return list.lastIndexOf(o)
    }

    public func listIterator(): ListIterator {
    return listIterator(0)
    }

    public func hasPrevious(): Bool {
    return i.hasPrevious()
    }

    public func previous(): Any {
    return i.previous()
    }

    public func nextIndex(): Int64 {
    return i.nextIndex()
    }

    public func previousIndex(): Int64 {
    return i.previousIndex()
    }

    public func subList(fromIndex: Int64, toIndex: Int64): Array {
    return new UnmodifiableList(list.subList(fromIndex, toIndex))
    }

    static public func enumeration(c: final Collection): Enumeration {
    return new Enumeration()        {
            Iterator i = c.iterator();

            public boolean hasMoreElements()
            {
                return i.hasNext();
            }

            public Object nextElement()
            {
                return i.next();
            }
        }
    }

    public func hasMoreElements(): Bool {
    return i.hasNext()
    }

    public func nextElement(): Any {
    return i.next()
    }

    static public func unmodifiableMap(s: HashMap): HashMap {
    return UnmodifiableMap(s)
    }

    public func containsKey(o: Any): Bool {
    return c.containsKey(o)
    }

    public func containsValue(o: Any): Bool {
    return c.containsValue(o)
    }

    public func put(o: Any, o2: Any): Any {
    throw Error()
    }

    public func putAll(map: HashMap) {
    throw Error()
    }

    public func keySet(): HashSet {
    return Collections.unmodifiableSet(c.keys)
    }

    public func values(): Collection {
    return new UnmodifiableCollection(c.values)
    }

    public func entrySet(): HashSet {
    return Collections.unmodifiableSet(c.entries)
    }

    static public func synchronizedSet(set: HashSet): HashSet {
    return SyncSet(set)
    }

}