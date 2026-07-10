// LinkageData.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.LinkageData
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::ieee1609dot2::basetypes::GroupLinkageValue
use bouncycastle::oer::its::ieee1609dot2::basetypes::IValue
use bouncycastle::oer::its::ieee1609dot2::basetypes::LinkageValue

class LinkageData {

    static public func getInstance(src: Any): LinkageData {
    if (src instanceof LinkageData)        {
            return (LinkageData) {
        src
    }
    else if (src != null)        {
            return new LinkageData(ASN1Sequence.getInstance(src));
        }
    return null
    }

    public func getICert(): IValue {
    return iCert
    }

    public func getLinkageValue(): LinkageValue {
    return linkageValue
    }

    public func getGroupLinkageValue(): GroupLinkageValue {
    return groupLinkageValue
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{iCert, linkageValue, OEROptional.getInstance(groupLinkageValue)}
    )
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setICert(iCert: IValue): Builder {
    this.iCert = iCert
    return this
    }

    public func setLinkageValue(linkageValue: LinkageValue): Builder {
    this.linkageValue = linkageValue
    return this
    }

    public func setGroupLinkageValue(groupLinkageValue: GroupLinkageValue): Builder {
    this.groupLinkageValue = groupLinkageValue
    return this
    }

    public func createLinkageData(): LinkageData {
    return LinkageData(iCert, linkageValue, groupLinkageValue)
    }

}