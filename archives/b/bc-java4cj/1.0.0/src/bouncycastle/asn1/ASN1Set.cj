// ASN1Set.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1Set
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use std::collection
use std::io

class ASN1Set {

    static public func getInstance(obj: Any): ASN1Set {
    if (obj == null || obj instanceof ASN1Set)        {
            return (ASN1Set) {
        obj
    }
    //      else if (obj instanceof ASN1SetParser)
    else if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1Set)
            {
                return (ASN1Set)primitive;
            }
        }
    else if (obj instanceof byte[])        {
            try
            {
                return (ASN1Set)TYPE.fromByteArray((byte[])obj);
            }
            catch (IOException e)
            {
                throw new IllegalArgumentException("failed to construct set from byte[]: " + e.getMessage());
            }
        }
    throw Error("unknown object in getInstance")
    }

    public func getObjects(): Enumeration {
    return new Enumeration()        {
            private int pos = 0;

            public boolean hasMoreElements()
            {
                return pos < elements.size;
            }

            public Object nextElement()
            {
                if (pos < elements.size)
                {
                    return elements[pos++];
                }
                throw new NoSuchElementException();
            }
        }
    }

    public func hasMoreElements(): Bool {
    return pos < elements.size
    }

    public func nextElement(): Any {
    if (pos < elements.size) {
        return elements[pos++]
    }
    throw NoSuchElementException()
    }

    public func getObjectAt(index: Int64): ASN1Encodable {
    return elements[index]
    }

    public func size(): Int64 {
    return elements.size
    }

    public func toArray(): Array<ASN1Encodable> {
    return ASN1EncodableVector.cloneElements(elements)
    }

    public func parser(): ASN1SetParser {
    final int count = size()
    return new ASN1SetParser()        {
            private int pos = 0;

            public ASN1Encodable readObject() throws IOException
            {
                if (count == pos)
                {
                    return null;
                }

                ASN1Encodable obj = elements[pos++];
                if (obj instanceof ASN1Sequence)
                {
                    return ((ASN1Sequence)obj).parser();
                }
                if (obj instanceof ASN1Set)
                {
                    return ((ASN1Set)obj).parser();
                }

                return obj;
            }

            public ASN1Primitive getLoadedObject()
            {
                return ASN1Set.this;
            }

            public ASN1Primitive toASN1Primitive()
            {
                return ASN1Set.this;
            }
        }
    }

    public func readObject(): ASN1Encodable {
    if (count == pos) {
        return null
    }
    let obj: ASN1Encodable = elements[pos++]
    if (obj instanceof ASN1Sequence)                {
                    return ((ASN1Sequence)obj).parser() {
    }
    if (obj instanceof ASN1Set)                {
                    return ((ASN1Set)obj).parser() {
    }
    return obj
    }

    public func getLoadedObject(): ASN1Primitive {
    return ASN1Set.this
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ASN1Set.this
    }

    public func hashCode(): Int64 {
    //        return Arrays.hashCode(elements);
    let i: Int64 = elements.size
    let hc: Int64 = i + 1
    // NOTE: Order-independent contribution of elements to avoid sorting
    d sorting        while (--i >= 0)        {
            hc += elements[i].toASN1Primitive().hashCode();
        }
    return hc
    }

    public func toString(): String {
    let count: Int64 = size()
    if (0 == count) {
        return "[]"
    }
    let sb: StringBuilder = StringBuilder()
    sb.append('[')
    var i = 0
    while (;)        {
            sb.append(elements[i])) {
        break
        }
            sb.append(", ")
        if (++i >= count
    }
    sb.append(']')
    return sb.toString()
    }

    public func iterator(): Iterator<ASN1Encodable> {
    return new Arrays.Iterator<ASN1Encodable>(toArray())
    }

    static public func getDEREncoded(obj: ASN1Encodable): Array<Int8> {
    try        {
            return obj.toASN1Primitive().getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw new IllegalArgumentException("cannot encode object added to SET");
        }
    }

    static public func lessThanOrEqual(a: Array<Int8>, b: Array<Int8>): Bool {
    //        assert a.length >= 2 && b.length >= 2;
    // * NOTE: Set elements in DER encodings are ordered first according to their tags (class and
         * number); the CONSTRUCTED bit is not part of the tag.
         * 
         * For SET-OF, this is unimportant. All elements have the same tag and DER requires them to
         * either all be in constructed form or all in primitive form, according to that tag. The
         * elements are effectively ordered according to their content octets.
         * 
         * For SET, the elements will have distinct tags, and each will be in constructed or
         * primitive form accordingly. Failing to ignore the CONSTRUCTED bit could therefore lead to
         * ordering inversions.
    // int a0 = a[0] & (~BERTags.CONSTRUCTED & 0xff);
    let b0: Int64 = b[0] & (~BERTags.CONSTRUCTED & 0xff)
    if (a0 != b0) {
        return a0 < b0
    }
    let last: Int64 = min(a.size, b.size) - 1
    for (i in 0..last) {
        if (a[i] != b[i])            {
                return (a[i] & 0xFF) < (b[i] & 0xFF) {
        }
    }
    return (a[last] & 0xFF) <= (b[last] & 0xFF)
    }

    static public func sort(t: Array<ASN1Encodable>) {
    let count: Int64 = t.size
    if (count < 2) {
        return
    }
    let eh: ASN1Encodable = t[0], ei = t[1]
    let bh: Array<Int8> = getDEREncoded(eh), bi = getDEREncoded(ei)
    if (lessThanOrEqual(bi, bh)) {
        ASN1Encodable et = ei; ei = eh; eh = et;
            byte[] bt = bi; bi = bh; bh = bt
    }
    for (i in 0..count) {
        let e2: ASN1Encodable = t[i]
        let b2: Array<Int8> = getDEREncoded(e2)
        if (lessThanOrEqual(bi, b2)) {
            t[i - 2] = eh;
                eh = ei; bh = bi;
                ei = e2; bi = b2;
                continue
        }
        if (lessThanOrEqual(bh, b2)) {
            t[i - 2] = eh;
                eh = e2; bh = b2;
                continue
        }
        let j: Int64 = i - 1
        while (--j > 0)            {
                ASN1Encodable e1 = t[j - 1];
                byte[] b1 = getDEREncoded(e1);

                if (lessThanOrEqual(b1, b2)) {
            break
            }

                t[j] = e1
        }
        t[j] = e2
    }
    t[count - 2] = eh
    t[count - 1] = ei
    }

}