// XMSSUtil.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSUtil
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::crypto::Digest
use bouncycastle::util::Arrays
use bouncycastle::util::encoders::Hex
use std::collection
use std::io

class XMSSUtil {

    static public func log2(n: Int64): Int64 {
    let log: Int64 = 0
    while ((n >>= 1) != 0) {
        log++
    }
    return log
    }

    static public func toBytesBigEndian(value: Int64, sizeInByte: Int64): Array<Int8> {
    let out: Array<Int8> = Array<Int8>(sizeInByte)
    var i = (sizeInByte - 1)
    while (i >= 0) {
        out[i] = (byte)value
        value >>>= 8
        i--
    }
    return out
    }

    static public func longToBigEndian(value: Int64, in: Array<Int8>, offset: Int64) {
    if (in == null)        {
            throw new NullPointerException("in == null") {
    }
    if ((in.size - offset) < 8)        {
            throw new IllegalArgumentException("not enough space in array") {
    }
    in[offset] = (byte)((value >> 56) & 0xff)
    in[offset + 1] = (byte)((value >> 48) & 0xff)
    in[offset + 2] = (byte)((value >> 40) & 0xff)
    in[offset + 3] = (byte)((value >> 32) & 0xff)
    in[offset + 4] = (byte)((value >> 24) & 0xff)
    in[offset + 5] = (byte)((value >> 16) & 0xff)
    in[offset + 6] = (byte)((value >> 8) & 0xff)
    in[offset + 7] = (byte)((value) & 0xff)
    }

    static public func bytesToXBigEndian(in: Array<Int8>, offset: Int64, size: Int64): Int64 {
    if (in == null)        {
            throw new NullPointerException("in == null") {
    }
    let res: Int64 = 0
    for (i in 0..(offset + size)) {
        res = (res << 8) | (in[i] & 0xff)
    }
    return res
    }

    static public func cloneArray(in: Array<Int8>): Array<Int8> {
    if (in == null)        {
            throw new NullPointerException("in == null") {
    }
    let out: Array<Int8> = Array<Int8>(in.size)
    Array::copyOf(in,  in.size)
    return out
    }

    static public func areEqual(a: Array<Array<Int8>>, b: Array<Array<Int8>>): Bool {
    if (hasNullPointer(a) || hasNullPointer(b))        {
            throw new NullPointerException("a or b == null") {
    }
    for (i in 0..a.size) {
        if (!Arrays.areEqual(a[i], b[i])) {
            return false
        }
    }
    return true
    }

    static public func dumpByteArray(x: Array<Array<Int8>>) {
    if (hasNullPointer(x))        {
            throw new NullPointerException("x has null pointers") {
    }
    for (i in 0..x.size) {
        // -DM Hex.toHexString
        // -DM System.out.println
        .out.println            stdout.println(Hex.toHexString(x[i]))
    }
    }

    static public func hasNullPointer(in: Array<Array<Int8>>): Bool {
    if (in == null) {
        return true
    }
    for (i in 0..in.size) {
        if (in[i] == null) {
            return true
        }
    }
    return false
    }

    static public func copyBytesAtOffset(dst: Array<Int8>, src: Array<Int8>, offset: Int64) {
    if (dst == null)        {
            throw new NullPointerException("dst == null") {
    }
    if (src == null)        {
            throw new NullPointerException("src == null") {
    }
    if (offset < 0)        {
            throw new IllegalArgumentException("offset hast to be >= 0") {
    }
    if ((src.size + offset) > dst.size)        {
            throw new IllegalArgumentException("src length + offset must not be greater than size of destination") {
    }
    for (i in 0..src.size) {
        dst[offset + i] = src[i]
    }
    }

    static public func extractBytesAtOffset(src: Array<Int8>, offset: Int64, length: Int64): Array<Int8> {
    if (src == null)        {
            throw new NullPointerException("src == null") {
    }
    if (offset < 0)        {
            throw new IllegalArgumentException("offset hast to be >= 0") {
    }
    if (length < 0)        {
            throw new IllegalArgumentException("length hast to be >= 0") {
    }
    if ((offset + length) > src.size)        {
            throw new IllegalArgumentException("offset + length must not be greater then size of source array") {
    }
    let out: Array<Int8> = Array<Int8>(length)
    for (i in 0..out.size) {
        out[i] = src[offset + i]
    }
    return out
    }

    static public func isIndexValid(height: Int64, index: Int64): Bool {
    if (index < 0)        {
            throw new IllegalStateException("index must not be negative") {
    }
    return index < (1L << height)
    }

    static public func getDigestSize(digest: Digest): Int64 {
    if (digest == null)        {
            throw new NullPointerException("digest == null") {
    }
    let algorithmName: String = digest.getAlgorithmName()
    if (algorithmName == "SHAKE128") {
        return 32
    }
    if (algorithmName == "SHAKE256") {
        return 64
    }
    return digest.getDigestSize()
    }

    static public func getTreeIndex(index: Int64, xmssTreeHeight: Int64): Int64 {
    return index >> xmssTreeHeight
    }

    static public func getLeafIndex(index: Int64, xmssTreeHeight: Int64): Int64 {
    return (index & ((1L << xmssTreeHeight) - 1L)).toInt64()
    }

    static public func serialize(obj: Any): Array<Int8> {
    let out: ByteArrayOutputStream = ByteArrayOutputStream()
    let oos: ObjectOutputStream = ObjectOutputStream(out)
    oos.writeObject(obj)
    oos.flush()
    return out.toByteArray()
    }

    static public func deserialize(data: Array<Int8>, clazz: final Class): Any {
    let in: ByteArrayInputStream = ByteArrayInputStream(data)
    let is: ObjectInputStream = CheckingStream(clazz, in)
    let obj: Any = is.readObject()
    if (is.available() != 0)        {
            throw new IOException("unexpected data found at end of ObjectInputStream") {
    }
    // you'd hope this would always succeed!
    succeed!        if (clazz.isInstance(obj))        {
            return obj;
        }
    else        {
            throw new IOException("unexpected class found in ObjectInputStream");
        }
    }

    static public func calculateTau(index: Int64, height: Int64): Int64 {
    let tau: Int64 = 0
    for (i in 0..height) {
        if (((index >> i) & 1) == 0) {
            tau = i;
                break
        }
    }
    return tau
    }

    static public func isNewBDSInitNeeded(globalIndex: Int64, xmssHeight: Int64, layer: Int64): Bool {
    if (globalIndex == 0) {
        return false
    }
    return (if((globalIndex % (long)pow((1 << xmssHeight), layer + 1) == 0)) { true } else { false })
    }

    static public func isNewAuthenticationPathNeeded(globalIndex: Int64, xmssHeight: Int64, layer: Int64): Bool {
    if (globalIndex == 0) {
        return false
    }
    return (if(((globalIndex + 1) % (long)pow((1 << xmssHeight), layer) == 0)) { true } else { false })
    }

    public func resolveClass(desc: ObjectStreamClass): Type<Any> {
    if (!found)            {
                if (!desc.name.equals(mainClass.name))
                {
                    throw new InvalidClassException(
                        "unexpected class: ", desc.name) {
    }
    else {
        found = true;
                }
    }
    else            {
                if (!components.contains(desc.name))
                {
                    throw new InvalidClassException(
                          "unexpected class: ", desc.name);
                }
            }
    return super.resolveClass(desc)
    }

}