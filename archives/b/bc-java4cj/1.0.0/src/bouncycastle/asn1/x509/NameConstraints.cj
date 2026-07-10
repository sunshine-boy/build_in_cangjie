// NameConstraints.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.NameConstraints
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use std::collection

class NameConstraints {

    static public func getInstance(obj: Any): NameConstraints {
    if (obj instanceof NameConstraints)        {
            return (NameConstraints) {
        obj
    }
    if (obj != null)        {
            return new NameConstraints(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func createArray(subtree: ASN1Sequence): Array<GeneralSubtree> {
    // GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF GeneralSubtree (RFC 5280 sec. 4.2.1.10)
    .2.1.10)        if (subtree.size < 1)        {
            throw new IllegalArgumentException("sequence may not be empty");
        }
    let ar: Array<GeneralSubtree> = Array<GeneralSubtree>(subtree.size)
    i != ar.size
    i++)        {
            ar[i] = GeneralSubtree.getInstance(subtree.getObjectAt(i));
        }
    return ar
    }

    public func getPermittedSubtrees(): Array<GeneralSubtree> {
    return cloneSubtree(permitted)
    }

    public func getExcludedSubtrees(): Array<GeneralSubtree> {
    return cloneSubtree(excluded)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (permitted != null)        {
            v.append(new DERTaggedObject(false, 0, new DERSequence(permitted))) {
    }
    if (excluded != null)        {
            v.append(new DERTaggedObject(false, 1, new DERSequence(excluded))) {
    }
    return DERSequence(v)
    }

    static public func cloneSubtree(subtrees: Array<GeneralSubtree>): Array<GeneralSubtree> {
    if (subtrees != null)        {
            GeneralSubtree[] rv = new GeneralSubtree[subtrees.size];

            System.arraycopy(subtrees, 0, rv, 0, rv.size) {
        ;

            return rv
    }
    return null
    }

}