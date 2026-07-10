// LazyEncodedSequence.cj — 自动翻译
// 源: org.bouncycastle.asn1.LazyEncodedSequence
// 模块: bouncycastle::asn1

use std::collection
use std::io

class is {

    public func getObjectAt(index: Int64): ASN1Encodable {
    force()
    return super.getObjectAt(index)
    }

    public func getObjects(): Enumeration {
    let encoded: Array<Int8> = getContents()
    if (null != encoded)        {
            return new LazyConstructionEnumeration(encoded, contentsDepth) {
    }
    return super.getObjects()
    }

    public func hashCode(): Int64 {
    force()
    return super.hash()
    }

    public func iterator(): Iterator<ASN1Encodable> {
    force()
    return super.iterator()
    }

    public func size(): Int64 {
    force()
    return super.size
    }

    public func toArray(): Array<ASN1Encodable> {
    force()
    return super.toArray()
    }

    public func force() {
    if (null != encoded)        {
            ASN1InputStream aIn = new ASN1InputStream(encoded, true, contentsDepth);
            try
            {
                ASN1EncodableVector v = aIn.readVector();
                aIn.close();

                this.elements = v.takeElements();
                this.encoded = null;
            }
            catch (IOException e)
            {
                throw new ASN1ParsingException("malformed ASN.1: " + e, e) {
        ;
            }
    }
    }

    public func getContents(): Array<Int8> {
    return encoded
    }

}