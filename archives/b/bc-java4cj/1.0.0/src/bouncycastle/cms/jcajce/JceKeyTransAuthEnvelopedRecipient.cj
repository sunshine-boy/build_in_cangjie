// JceKeyTransAuthEnvelopedRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKeyTransAuthEnvelopedRecipient
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::cms::RecipientOperator
use javax::crypto::Cipher
use std::security

class JceKeyTransAuthEnvelopedRecipient {

    public func getRecipientOperator(keyEncryptionAlgorithm: AlgorithmIdentifier, contentEncryptionAlgorithm: final AlgorithmIdentifier, encryptedContentEncryptionKey: Array<Int8>): RecipientOperator {
    let secretKey: Key = extractSecretKey(keyEncryptionAlgorithm, contentEncryptionAlgorithm, encryptedContentEncryptionKey)
    final Cipher dataCipher = contentHelper.createContentCipher(secretKey, contentEncryptionAlgorithm)
    return new RecipientOperator(new CMSInputAEADDecryptor(contentEncryptionAlgorithm, dataCipher))
    }

}