// KMIPCryptographicParameters.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.object.KMIPCryptographicParameters
// 模块: bouncycastle::kmip::wire::object

use bouncycastle::kmip::wire::enumeration::KMIPBlockCipherMode
use bouncycastle::kmip::wire::enumeration::KMIPCryptographicAlgorithm
use bouncycastle::kmip::wire::enumeration::KMIPDigitalSignatureAlgorithm
use bouncycastle::kmip::wire::enumeration::KMIPHashingAlgorithm
use bouncycastle::kmip::wire::enumeration::KMIPKeyRoleType
use bouncycastle::kmip::wire::enumeration::KMIPMaskGenerator
use bouncycastle::kmip::wire::enumeration::KMIPPaddingMethod

class KMIPCryptographicParameters {

    public func getBlockCipherMode(): KMIPBlockCipherMode {
    return blockCipherMode
    }

    public func setBlockCipherMode(blockCipherMode: KMIPBlockCipherMode) {
    this.blockCipherMode = blockCipherMode
    }

    public func getPaddingMethod(): KMIPPaddingMethod {
    return KMIPPaddingMethod
    }

    public func setPaddingMethod(KMIPPaddingMethod: KMIPPaddingMethod) {
    this.KMIPPaddingMethod = KMIPPaddingMethod
    }

    public func getHashingAlgorithm(): KMIPHashingAlgorithm {
    return hashingAlgorithm
    }

    public func setHashingAlgorithm(hashingAlgorithm: KMIPHashingAlgorithm) {
    this.hashingAlgorithm = hashingAlgorithm
    }

    public func getKeyRoleType(): KMIPKeyRoleType {
    return keyRoleType
    }

    public func setKeyRoleType(KMIPKeyRoleType: KMIPKeyRoleType) {
    this.keyRoleType = KMIPKeyRoleType
    }

    public func getDigitalSignatureAlgorithm(): KMIPDigitalSignatureAlgorithm {
    return digitalSignatureAlgorithm
    }

    public func setDigitalSignatureAlgorithm(digitalSignatureAlgorithm: KMIPDigitalSignatureAlgorithm) {
    this.digitalSignatureAlgorithm = digitalSignatureAlgorithm
    }

    public func getCryptographicAlgorithm(): KMIPCryptographicAlgorithm {
    return cryptographicAlgorithm
    }

    public func setCryptographicAlgorithm(cryptographicAlgorithm: KMIPCryptographicAlgorithm) {
    this.cryptographicAlgorithm = cryptographicAlgorithm
    }

    public func getRandomIV(): Bool {
    return randomIV
    }

    public func setRandomIV(randomIV: Bool) {
    this.randomIV = randomIV
    }

    public func getIvLength(): Int64 {
    return ivLength
    }

    public func setIvLength(ivLength: Int64) {
    this.ivLength = ivLength
    }

    public func getTagLength(): Int64 {
    return tagLength
    }

    public func setTagLength(tagLength: Int64) {
    this.tagLength = tagLength
    }

    public func getFixedFieldLength(): Int64 {
    return fixedFieldLength
    }

    public func setFixedFieldLength(fixedFieldLength: Int64) {
    this.fixedFieldLength = fixedFieldLength
    }

    public func getInvocationFieldLength(): Int64 {
    return invocationFieldLength
    }

    public func setInvocationFieldLength(invocationFieldLength: Int64) {
    this.invocationFieldLength = invocationFieldLength
    }

    public func getCounterLength(): Int64 {
    return counterLength
    }

    public func setCounterLength(counterLength: Int64) {
    this.counterLength = counterLength
    }

    public func getInitialCounterValue(): Int64 {
    return initialCounterValue
    }

    public func setInitialCounterValue(initialCounterValue: Int64) {
    this.initialCounterValue = initialCounterValue
    }

    public func getSaltLength(): Int64 {
    return saltLength
    }

    public func setSaltLength(saltLength: Int64) {
    this.saltLength = saltLength
    }

    public func getMaskGenerator(): KMIPMaskGenerator {
    return maskGenerator
    }

    public func setMaskGenerator(maskGenerator: KMIPMaskGenerator) {
    this.maskGenerator = maskGenerator
    }

    public func getMaskGeneratorHashingAlgorithm(): KMIPHashingAlgorithm {
    return maskGeneratorHashingAlgorithm
    }

    public func setMaskGeneratorHashingAlgorithm(maskGeneratorKMIPHashingAlgorithm: KMIPHashingAlgorithm) {
    this.maskGeneratorHashingAlgorithm = maskGeneratorKMIPHashingAlgorithm
    }

    public func getPSource(): Array<Int8> {
    return pSource
    }

    public func setPSource(pSource: Array<Int8>) {
    this.pSource = pSource
    }

    public func getTrailerField(): Int64 {
    return trailerField
    }

    public func setTrailerField(trailerField: Int64) {
    this.trailerField = trailerField
    }

}