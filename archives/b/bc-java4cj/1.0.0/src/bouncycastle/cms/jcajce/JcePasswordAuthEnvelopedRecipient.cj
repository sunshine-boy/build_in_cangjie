// JcePasswordAuthEnvelopedRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JcePasswordAuthEnvelopedRecipient
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::cms::RecipientOperator
use javax::crypto::Cipher
use std::security

class JcePasswordAuthEnvelopedRecipient {

    public func getRecipientOperator(keyEncryptionAlgorithm: AlgorithmIdentifier, contentMacAlgorithm: final AlgorithmIdentifier, derivedKey: Array<Int8>, encryptedContentEncryptionKey: Array<Int8>): RecipientOperator {
    let secretKey: Key = extractSecretKey(keyEncryptionAlgorithm, contentMacAlgorithm, derivedKey, encryptedContentEncryptionKey)
    final Cipher dataCipher = helper.createContentCipher(secretKey, contentMacAlgorithm)
    return new RecipientOperator(new CMSInputAEADDecryptor(contentMacAlgorithm, dataCipher))
    }

}