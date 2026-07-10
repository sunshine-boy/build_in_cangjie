// GroupLinkageValue.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.GroupLinkageValue
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::oer::its::ItsUtils
use bouncycastle::util::Arrays

class GroupLinkageValue {

    public func assertValues() {
    if (jValue == null || jValue.getOctets().length != 4)        {
            throw new IllegalArgumentException("jValue is null or not four bytes long") {
    }
    if (value == null || value.getOctets().length != 9)        {
            throw new IllegalArgumentException("value is null or not nine bytes long") {
    }
    }

    static public func getInstance(src: Any): GroupLinkageValue {
    if (src instanceof GroupLinkageValue)        {
            return (GroupLinkageValue) {
        src
    }
    else if (src != null)        {
            return new GroupLinkageValue(ASN1Sequence.getInstance(src));
        }
    return null
    }

    public func getJValue(): ASN1OctetString {
    return jValue
    }

    public func getValue(): ASN1OctetString {
    return value
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(jValue, value)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setJValue(jValue: ASN1OctetString): Builder {
    this.jValue = jValue
    return this
    }

    public func setValue(value: ASN1OctetString): Builder {
    this.value = value
    return this
    }

    public func createGroupLinkageValue(): GroupLinkageValue {
    return GroupLinkageValue(jValue, value)
    }

}