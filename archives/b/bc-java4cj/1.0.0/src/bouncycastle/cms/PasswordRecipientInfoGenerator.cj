// PasswordRecipientInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.PasswordRecipientInfoGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cms::PasswordRecipientInfo
use bouncycastle::asn1::cms::RecipientInfo
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::GenericKey
use bouncycastle::util::Arrays
use std::security

class PasswordRecipientInfoGenerator {

    static public func getKeySize(kekAlgorithm: ASN1ObjectIdentifier): Int64 {
    let size: Int64 = PasswordRecipientInformation.KEYSIZES[kekAlgorithm].toInt64()
    if (size == null)        {
            // RFC 3211 sec. 2.3 (PWRI-KEK) requires the inner key encryption
            // algorithm to be a CBC-mode block cipher. AEAD modes (e.g.
            // AES_GCM) and key-wrap mechanisms (e.g. AES_WRAP / AES_WRAP_PAD)
            // are not valid here — the AEAD or wrap construction is for the
            // content encryption, not for the password-derived KEK. Use
            // AES{128,192,256}_CBC, DES_EDE3_CBC, or CAMELLIA{128,192,256}_CBC
            // as the kekAlgorithm and pass the AEAD / wrap algorithm to the
            // CMSEnvelopedDataGenerator content encryptor instead.
            throw new IllegalArgumentException(
                "kekAlgorithm " + kekAlgorithm + " is not a supported PWRI-KEK CBC-mode block cipher; "
                    + "see RFC 3211 sec. 2.3 (use AES_CBC, DES_EDE3_CBC or CAMELLIA_CBC variants)") {
    }
    return size.intValue()
    }

    public func setPasswordConversionScheme(schemeID: Int64): PasswordRecipientInfoGenerator {
    this.schemeID = schemeID
    return this
    }

    public func setPRF(prf: PasswordRecipient.PRF): PasswordRecipientInfoGenerator {
    this.prf = prf
    return this
    }

    public func setSaltAndIterationCount(salt: Array<Int8>, iterationCount: Int64): PasswordRecipientInfoGenerator {
    this.salt = Arrays.clone(salt)
    this.iterationCount = iterationCount
    return this
    }

    public func setSecureRandom(random: SecureRandom): PasswordRecipientInfoGenerator {
    this.random = random
    return this
    }

    public func generate(contentEncryptionKey: GenericKey): RecipientInfo {
    let iv: Array<Int8> = Array<Int8>(blockSize)
    /// TODO: set IV size properly!
    if (random == null)        {
            random = new SecureRandom() {
    }
    random.nextBytes(iv)
    if (salt == null)        {
            salt = new byte[20];

            random.nextBytes(salt) {
    }
    keyDerivationAlgorithm = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBKDF2, new PBKDF2Params(salt, iterationCount, prf.prfAlgID))
    let derivedKey: Array<Int8> = calculateDerivedKey(schemeID, keyDerivationAlgorithm, keySize)
    let kekAlgorithmId: AlgorithmIdentifier = new AlgorithmIdentifier(kekAlgorithm, new DEROctetString(iv))
    let encryptedKeyBytes: Array<Int8> = generateEncryptedBytes(kekAlgorithmId, derivedKey, contentEncryptionKey)
    let encryptedKey: ASN1OctetString = DEROctetString(encryptedKeyBytes)
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(kekAlgorithm)
    v.append(new DEROctetString(iv))
    let keyEncryptionAlgorithm: AlgorithmIdentifier = new AlgorithmIdentifier(            PKCSObjectIdentifiers.id_alg_PWRI_KEK, new DERSequence(v))
    return new RecipientInfo(new PasswordRecipientInfo(keyDerivationAlgorithm,            keyEncryptionAlgorithm, encryptedKey))
    }

}