// KMIPKeyWrappingSpecification.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.operation.KMIPKeyWrappingSpecification
// 模块: bouncycastle::kmip::wire::operation

use bouncycastle::kmip::wire::enumeration::KMIPEncodingOption
use bouncycastle::kmip::wire::enumeration::KMIPWrappingMethod
use bouncycastle::kmip::wire::object::KMIPKeyInformation

class KMIPKeyWrappingSpecification {

    public func getWrappingMethod(): KMIPWrappingMethod {
    return wrappingMethod
    }

    public func setWrappingMethod(wrappingMethod: KMIPWrappingMethod) {
    this.wrappingMethod = wrappingMethod
    }

    public func getEncryptionKeyInformation(): KMIPKeyInformation {
    return encryptionKeyInformation
    }

    public func setEncryptionKeyInformation(encryptionKeyInformation: KMIPKeyInformation) {
    this.encryptionKeyInformation = encryptionKeyInformation
    }

    public func getMacSignatureKeyInformation(): KMIPKeyInformation {
    return macSignatureKeyInformation
    }

    public func setMacSignatureKeyInformation(macSignatureKeyInformation: KMIPKeyInformation) {
    this.macSignatureKeyInformation = macSignatureKeyInformation
    }

    public func getAttributeNames(): Array<String> {
    return attributeNames
    }

    public func setAttributeNames(attributeNames: Array<String>) {
    this.attributeNames = attributeNames
    }

    public func getEncodingOption(): KMIPEncodingOption {
    return encodingOption
    }

    public func setEncodingOption(encodingOption: KMIPEncodingOption) {
    this.encodingOption = encodingOption
    }

}