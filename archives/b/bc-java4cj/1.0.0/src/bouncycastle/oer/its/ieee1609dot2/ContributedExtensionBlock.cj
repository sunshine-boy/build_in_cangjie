// ContributedExtensionBlock.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.ContributedExtensionBlock
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils
use bouncycastle::oer::its::etsi103097::extension::EtsiOriginatingHeaderInfoExtension
use std::collection

class ContributedExtensionBlock {

    static public func getInstance(src: Any): ContributedExtensionBlock {
    if (src instanceof ContributedExtensionBlock)        {
            return (ContributedExtensionBlock) {
        src
    }
    if (src != null)        {
            return new ContributedExtensionBlock(ASN1Sequence.getInstance(src)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(contributorId, ItsUtils.toSequence(extns))
    }

    public func getContributorId(): HeaderInfoContributorId {
    return contributorId
    }

    public func getExtns(): EtsiOriginatingHeaderInfoExtension {
    return extns
    }

}