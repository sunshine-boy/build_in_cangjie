// ContributedExtensionBlocks.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.ContributedExtensionBlocks
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class ContributedExtensionBlocks {

    static public func builder(): Builder {
    return Builder()
    }

    public func getContributedExtensionBlocks(): ContributedExtensionBlock {
    return contributedExtensionBlocks
    }

    public func size(): Int64 {
    return contributedExtensionBlocks.size
    }

    static public func getInstance(o: Any): ContributedExtensionBlocks {
    if (o instanceof ContributedExtensionBlocks)        {
            return (ContributedExtensionBlocks) {
        o
    }
    if (o != null)        {
            return new ContributedExtensionBlocks(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(contributedExtensionBlocks.toArray(new ContributedExtensionBlock[0]))
    }

    public func add(blocks: ContributedExtensionBlock...): Builder {
    extensionBlocks.appendAll([blocks])
    return this
    }

    public func build(): ContributedExtensionBlocks {
    return ContributedExtensionBlocks(extensionBlocks)
    }

}