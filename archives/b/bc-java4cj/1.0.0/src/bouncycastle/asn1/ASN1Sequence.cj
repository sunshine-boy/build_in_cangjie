// ASN1Sequence.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1Sequence
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::collection
use std::io

class ASN1Sequence {

    static public func getInstance(obj: Any): ASN1Sequence {
    if (obj == null || obj instanceof ASN1Sequence)        {
            return (ASN1Sequence) {
        obj
    }
    //      else if (obj instanceof ASN1SequenceParser)
    else if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1Sequence)
            {
                return (ASN1Sequence)primitive;
            }
        }
    else if (obj instanceof byte[])        {
            try
            {
                return (ASN1Sequence)TYPE.fromByteArray((byte[])obj);
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("failed to construct sequence from byte[]", e);
            }
        }
    throw new IllegalArgumentException("unknown object in getInstance: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1Sequence {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1Sequence)
    }

    public func toArray(): Array<ASN1Encodable> {
    return ASN1EncodableVector.cloneElements(elements)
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

    public func parser(): ASN1SequenceParser {
    // NOTE: Call size() here to 'force' a LazyEncodedSequence
    Sequence        final int count = size()
    return new ASN1SequenceParser()        {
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
                return ASN1Sequence.this;
            }

            public ASN1Primitive toASN1Primitive()
            {
                return ASN1Sequence.this;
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
    return ASN1Sequence.this
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ASN1Sequence.this
    }

    public func getObjectAt(index: Int64): ASN1Encodable {
    return elements[index]
    }

    public func size(): Int64 {
    return elements.size
    }

    public func hashCode(): Int64 {
    //        return Arrays.hashCode(elements);
    let i: Int64 = elements.size
    let hc: Int64 = i + 1
    while (--i >= 0)        {
            hc *= 257;
            hc ^= elements[i].toASN1Primitive().hashCode() {
    }
    return hc
    }

    public func toString(): String {
    // NOTE: Call size() here to 'force' a LazyEncodedSequence
    Sequence        int count = size()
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
    return new Arrays.Iterator<ASN1Encodable>(elements)
    }

}