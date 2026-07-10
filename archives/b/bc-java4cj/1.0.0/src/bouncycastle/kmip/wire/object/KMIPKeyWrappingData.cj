// KMIPKeyWrappingData.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.object.KMIPKeyWrappingData
// 模块: bouncycastle::kmip::wire::object

use bouncycastle::kmip::wire::enumeration::KMIPEncodingOption
use bouncycastle::kmip::wire::enumeration::KMIPWrappingMethod

class KMIPKeyWrappingData {

    public func getWrappingMethod(): KMIPWrappingMethod {
    return wrappingMethod
    }

    public func setWrappingMethod(KMIPWrappingMethod: KMIPWrappingMethod) {
    this.wrappingMethod = KMIPWrappingMethod
    }

    public func getEncryptionKeyInfo(): KMIPKeyInformation {
    return encryptionKeyInfo
    }

    public func setEncryptionKeyInfo(encryptionKeyInfo: KMIPKeyInformation) {
    this.encryptionKeyInfo = encryptionKeyInfo
    }

    public func getMacSignatureKeyInfo(): KMIPKeyInformation {
    return macSignatureKeyInfo
    }

    public func setMacSignatureKeyInfo(macSignatureKeyInfo: KMIPKeyInformation) {
    this.macSignatureKeyInfo = macSignatureKeyInfo
    }

    public func getMacSignature(): Array<Int8> {
    return macSignature
    }

    public func setMacSignature(macSignature: Array<Int8>) {
    this.macSignature = macSignature
    }

    public func getIvCounterNonce(): Array<Int8> {
    return ivCounterNonce
    }

    public func setIvCounterNonce(ivCounterNonce: Array<Int8>) {
    this.ivCounterNonce = ivCounterNonce
    }

    public func getEncodingOption(): KMIPEncodingOption {
    return encodingOption
    }

    public func setEncodingOption(KMIPEncodingOption: KMIPEncodingOption) {
    this.encodingOption = KMIPEncodingOption
    }

}