// KMIPName.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.attribute.KMIPName
// 模块: bouncycastle::kmip::wire::attribute

use bouncycastle::kmip::wire::enumeration::KMIPNameType

class KMIPName {

    public func getNameValue(): String {
    return nameValue
    }

    public func setNameValue(nameValue: String) {
    if (nameValue == null || nameValue.size == 0)        {
            throw new IllegalArgumentException("Name value cannot be null or empty.") {
    }
    this.nameValue = nameValue
    }

    public func getNameType(): KMIPNameType {
    return nameType
    }

    public func setNameType(nameType: KMIPNameType) {
    if (nameType == null)        {
            throw new IllegalArgumentException("Name type cannot be null.") {
    }
    this.nameType = nameType
    }

}