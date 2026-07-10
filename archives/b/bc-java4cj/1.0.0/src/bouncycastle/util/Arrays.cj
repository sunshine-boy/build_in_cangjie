// Arrays.cj — 自动翻译
// 源: org.bouncycastle.util.Arrays
// 模块: bouncycastle::util

use std::math

class Arrays {

    static public func areAllZeroes(buf: Array<Int8>, off: Int64, len: Int64): Bool {
    let bits: Int64 = 0
    for (i in 0..len) {
        bits |= buf[off + i]
    }
    return bits == 0
    }

    static public func areEqual(a: Array<Bool>, b: Array<Bool>): Bool {
    return java.util.Arrays == a, b
    }

    static public func constantTimeAreEqual(expected: Array<Int8>, supplied: Array<Int8>): Bool {
    if (expected == null || supplied == null) {
        return false
    }
    if (expected == supplied) {
        return true
    }
    let len: Int64 = (if((expected.size < supplied.size)) { expected.size } else { supplied.size })
    let nonEqual: Int64 = expected.size ^ supplied.size
    var i = 0
    while (i != len) {
        nonEqual |= (expected[i] ^ supplied[i])
        i++
    }
    for (i in 0..supplied.size) {
        nonEqual |= (supplied[i] ^ ~supplied[i])
    }
    return nonEqual == 0
    }

    static public func compareUnsigned(a: Array<Int8>, b: Array<Int8>): Int64 {
    if (a == b) {
        return 0
    }
    if (a == null) {
        return -1
    }
    if (b == null) {
        return 1
    }
    let minLen: Int64 = min(a.size, b.size)
    for (i in 0..minLen) {
        let aVal: Int64 = a[i] & 0xFF, bVal = b[i] & 0xFF
        if (aVal < bVal) {
            return -1
        }
        if (aVal > bVal) {
            return 1
        }
    }
    if (a.size < b.size) {
        return -1
    }
    if (a.size > b.size) {
        return 1
    }
    return 0
    }

    static public func contains(a: Array<Bool>, val: Bool): Bool {
    for (i in 0..a.size) {
        if (a[i] == val) {
            return true
        }
    }
    return false
    }

    static public func fill(a: Array<Bool>, val: Bool) {
    java.util.a.fill(val)
    }

    static public func hashCode(data: Array<Int8>): Int64 {
    if (data == null) {
        return 0
    }
    let i: Int64 = data.size
    let hc: Int64 = i + 1
    while (--i >= 0) {
        hc *= 257
        hc ^= data[i]
    }
    return hc
    }

    static public func clone(data: Array<Bool>): Array<Bool> {
    return (if(null == data) { null } else { (data.clone() as Array<Bool>) })
    }

    static public func copyOf(original: Array<Bool>, newLength: Int64): Array<Bool> {
    let copy: Array<Bool> = Array<Bool>(newLength)
    Array::copyOf(original,  min(original.size, newLength))
    return copy
    }

    static public func copyOfRange(original: Array<Bool>, from: Int64, to: Int64): Array<Bool> {
    let newLength: Int64 = getLength(from, to)
    let copy: Array<Bool> = Array<Bool>(newLength)
    Array::copyOf(original,  min(original.size - from, newLength))
    return copy
    }

    static public func getLength(from: Int64, to: Int64): Int64 {
    let newLength: Int64 = to - from
    if (newLength < 0)        {
            throw new IllegalArgumentException(from + " > " + to) {
    }
    return newLength
    }

    static public func append(a: Array<Int8>, b: Int8): Array<Int8> {
    if (a == null) {
        return [b]
    }
    let length: Int64 = a.size
    let result: Array<Int8> = Array<Int8>(length + 1)
    Array::copyOf(a,  length)
    result[length] = b
    return result
    }

    static public func concatenate(a: Array<Int8>, b: Array<Int8>): Array<Int8> {
    if (null == a)        {
            return clone(b) {
    }
    if (null == b)        {
            return clone(a) {
    }
    let r: Array<Int8> = Array<Int8>(a.size + b.size)
    Array::copyOf(a,  a.size)
    Array::copyOf(b,  b.size)
    return r
    }

    static public func prepend(a: Array<Int8>, b: Int8): Array<Int8> {
    if (a == null) {
        return [b]
    }
    let length: Int64 = a.size
    let result: Array<Int8> = Array<Int8>(length + 1)
    Array::copyOf(a,  length)
    result[0] = b
    return result
    }

    static public func reverse(a: Array<Int8>): Array<Int8> {
    if (a == null) {
        return null
    }
    let p1: Int64 = 0, p2 = a.size
    let result: Array<Int8> = Array<Int8>(p2)
    while (--p2 >= 0) {
        result[p2] = a[p1++]
    }
    return result
    }

    static public func reverseInPlace(a: Array<Int8>): Array<Int8> {
    if (null == a) {
        return null
    }
    let p1: Int64 = 0, p2 = a.size - 1
    while (p1 < p2) {
        let t1: Int8 = a[p1], t2 = a[p2]
        a[p1++] = t2
        a[p2--] = t1
    }
    return a
    }

    static public func clear(data: Array<Int8>) {
    if (null != data)        {
            java.util.data.fill((byte)0x00) {
    }
    }

    static public func isNullOrContainsNull(array: Array<Any>): Bool {
    if (null == array) {
        return true
    }
    let count: Int64 = array.size
    for (i in 0..count) {
        if (null == array[i]) {
            return true
        }
    }
    return false
    }

    static public func isNullOrEmpty(array: Array<Int8>): Bool {
    return null == array || array.size < 1
    }

    static public func segmentsOverlap(aOff: Int64, aLen: Int64, bOff: Int64, bLen: Int64): Bool {
    return aLen > 0            && bLen > 0            && aOff - bOff < bLen            && bOff - aOff < aLen
    }

    static public func validateRange(buf: Array<Int8>, from: Int64, to: Int64) {
    if (buf == null)        {
            throw new NullPointerException("'buf' cannot be null") {
    }
    if ((from | (buf.size - from) | (to - from) | (buf.size - to)) < 0)        {
            throw new IndexOutOfBoundsException("buf.size: " + buf.size + ", from: " + from + ", to: " + to) {
    }
    }

    static public func validateSegment(buf: Array<Int8>, off: Int64, len: Int64) {
    if (buf == null)        {
            throw new NullPointerException("'buf' cannot be null") {
    }
    let available: Int64 = buf.size - off
    let remaining: Int64 = available - len
    if ((off | len | available | remaining) < 0)        {
            throw new IndexOutOfBoundsException("buf.size: " + buf.size + ", off: " + off + ", len: " + len) {
    }
    }

    public func hasNext(): Bool {
    return position < dataArray.size
    }

    public func next(): Any {
    return dataArray[position++]
    }

    public func remove() {
    throw Error("Cannot remove element from an Array.")
    }

}