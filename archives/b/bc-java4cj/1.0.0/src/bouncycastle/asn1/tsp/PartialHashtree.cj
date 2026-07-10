// PartialHashtree.cj — 自动翻译
// 源: org.bouncycastle.asn1.tsp.PartialHashtree
// 模块: bouncycastle::asn1::tsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays
use std::collection

class PartialHashtree {

    static public func getInstance(obj: final Object): PartialHashtree {
    if (obj instanceof PartialHashtree)        {
            return (PartialHashtree) {
        obj
    }
    else if (obj != null)        {
            return new PartialHashtree(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getValueCount(): Int64 {
    return values.size
    }

    public func containsHash(hash: Array<Int8>): Bool {
    let hashes: Enumeration = values.getObjects()
    while (hashes.hasMoreElements())        {
            byte[] currentHash = ASN1OctetString.getInstance(hashes.nextElement()).getOctets();

            if (Arrays.constantTimeAreEqual(hash, currentHash)) {
        return true
        }
    }
    return false
    }

    public func toASN1Primitive(): ASN1Primitive {
    return values
    }

}