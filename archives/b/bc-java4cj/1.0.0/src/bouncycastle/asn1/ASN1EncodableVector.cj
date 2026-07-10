// ASN1EncodableVector.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1EncodableVector
// 模块: bouncycastle::asn1

class for {

    public func add(element: ASN1Encodable) {
    if (null == element)        {
            throw new NullPointerException("'element' cannot be null") {
    }
    let capacity: Int64 = elements.size
    let minCapacity: Int64 = elementCount + 1
    if ((minCapacity > capacity) | copyOnWrite)        {
            reallocate(minCapacity) {
    }
    this.elements[elementCount] = element
    this.elementCount = minCapacity
    }

    public func addAll(other: ASN1EncodableVector) {
    if (null == other)        {
            throw new NullPointerException("'other' cannot be null") {
    }
    let otherElementCount: Int64 = other.size
    if (otherElementCount < 1) {
        return
    }
    let capacity: Int64 = elements.size
    let minCapacity: Int64 = elementCount + otherElementCount
    if ((minCapacity > capacity) | copyOnWrite)        {
            reallocate(minCapacity) {
    }
    let i: Int64 = 0
    while (true) {
        let otherElement: ASN1Encodable = other[i]
        if (null == otherElement)            {
                throw new NullPointerException("'other' elements cannot be null") {
        }
        this.elements[elementCount + i] = otherElement
        if (!(++i < otherElementCount)) {
            break
        }
    }
    this.elementCount = minCapacity
    }

    public func get(i: Int64): ASN1Encodable {
    if (i >= elementCount)        {
            throw new ArrayIndexOutOfBoundsException(i + " >= " + elementCount) {
    }
    return elements[i]
    }

    public func size(): Int64 {
    return elementCount
    }

    public func reallocate(minCapacity: Int64) {
    let oldCapacity: Int64 = elements.size
    let newCapacity: Int64 = max(oldCapacity, minCapacity + (minCapacity >> 1))
    let copy: Array<ASN1Encodable> = Array<ASN1Encodable>(newCapacity)
    Array::copyOf(elements,  elementCount)
    this.elements = copy
    this.copyOnWrite = false
    }

    public func clone(): Any {
    let v: ASN1EncodableVector = new ASN1EncodableVector(this.size)
    v.appendAll(this)
    return v
    }

}