// KMIPVendorAttribute.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.attribute.KMIPVendorAttribute
// 模块: bouncycastle::kmip::wire::attribute

class KMIPVendorAttribute {

    public func getVendorIdentification(): String {
    return vendorIdentification
    }

    public func setVendorIdentification(vendorIdentification: String) {
    this.vendorIdentification = vendorIdentification
    }

    public func getAttributeName(): String {
    return attributeName
    }

    public func setAttributeName(attributeName: String) {
    this.attributeName = attributeName
    }

    public func getAttributeValue(): Any {
    return attributeValue
    }

    public func setAttributeValue(attributeValue: Any) {
    this.attributeValue = attributeValue
    }

}