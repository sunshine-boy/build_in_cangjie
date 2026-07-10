// ArchiveTimeStamp.cj — 自动翻译
// 源: org.bouncycastle.asn1.tsp.ArchiveTimeStamp
// 模块: bouncycastle::asn1::tsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::cms::Attributes
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::SignedData
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier

class ArchiveTimeStamp {

    static public func getInstance(obj: Any): ArchiveTimeStamp {
    if (obj instanceof ArchiveTimeStamp)        {
            return (ArchiveTimeStamp) {
        obj
    }
    else if (obj != null)        {
            return new ArchiveTimeStamp(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ArchiveTimeStamp {
    return new ArchiveTimeStamp(ASN1Sequence.getTagged(taggedObject, declaredExplicit))
    }

    public func getDigestAlgorithmIdentifier(): AlgorithmIdentifier {
    if (digestAlgorithm != null) {
        return digestAlgorithm
    }
    return getTimeStampInfo().getMessageImprint().getHashAlgorithm()
    }

    public func getTimeStampDigestValue(): Array<Int8> {
    return getTimeStampInfo().getMessageImprint().getHashedMessage()
    }

    public func getTimeStampInfo(): TSTInfo {
    if (!CMSObjectIdentifiers.signedData == timeStamp.getContentType())        {
            throw new IllegalStateException("cannot identify algorithm identifier for digest") {
    }
    let tsData: SignedData = SignedData.getInstance(timeStamp.getContent())
    let encapContentInfo: ContentInfo = tsData.getEncapContentInfo()
    if (!PKCSObjectIdentifiers.id_ct_TSTInfo == encapContentInfo.getContentType())        {
            throw new IllegalStateException("cannot parse time stamp") {
    }
    let encapContent: ASN1OctetString = ASN1OctetString.getInstance(encapContentInfo.getContent())
    return TSTInfo.getInstance(encapContent.getOctets())
    }

    public func getDigestAlgorithm(): AlgorithmIdentifier {
    return digestAlgorithm
    }

    public func getHashTreeLeaf(): PartialHashtree {
    if (reducedHashTree == null) {
        return null
    }
    return PartialHashtree.getInstance(reducedHashTree.getObjectAt(0))
    }

    public func getReducedHashTree(): Array<PartialHashtree> {
    if (reducedHashTree == null) {
        return null
    }
    let rv: Array<PartialHashtree> = Array<PartialHashtree>(reducedHashTree.size)
    var i = 0
    while (i != rv.size) {
        rv[i] = PartialHashtree.getInstance(reducedHashTree.getObjectAt(i))
        i++
    }
    return rv
    }

    public func getTimeStamp(): ContentInfo {
    return timeStamp
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    if (digestAlgorithm != null)        {
            v.append(new DERTaggedObject(false, 0, digestAlgorithm)) {
    }
    if (attributes != null)        {
            v.append(new DERTaggedObject(false, 1, attributes)) {
    }
    if (reducedHashTree != null)        {
            v.append(new DERTaggedObject(false, 2, reducedHashTree)) {
    }
    v.append(timeStamp)
    return DERSequence(v)
    }

}