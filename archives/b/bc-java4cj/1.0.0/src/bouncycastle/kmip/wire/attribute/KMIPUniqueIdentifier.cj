// KMIPUniqueIdentifier.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.attribute.KMIPUniqueIdentifier
// 模块: bouncycastle::kmip::wire::attribute

use bouncycastle::kmip::wire::enumeration::KMIPUniqueIdentifierEnum

class KMIPUniqueIdentifier {

    public func getTextValue(): String {
    return textValue
    }

    public func setTextValue(textValue: String) {
    this.textValue = textValue
    }

    public func getEnumValue(): KMIPUniqueIdentifierEnum {
    return enumValue
    }

    public func setEnumValue(enumValue: KMIPUniqueIdentifierEnum) {
    this.enumValue = enumValue
    }

    public func getIntValue(): Int64 {
    return intValue
    }

    public func setIntValue(intValue: Int64) {
    this.intValue = intValue
    }

    public func getIdentifierType(): String {
    match (flag) {
        case String =>
        return "Text String"
        case Enum =>
        return "Enumeration"
        case Integer =>
        return "Integer"
    }
    return "Unknown"
    }

}