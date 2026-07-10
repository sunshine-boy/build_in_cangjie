// JceKeyAgreeAuthEnvelopedRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKeyAgreeAuthEnvelopedRecipient
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cms::CMSException
use bouncycastle::cms::RecipientOperator
use javax::crypto::Cipher
use std::security

class for {

    public func getRecipientOperator(keyEncryptionAlgorithm: AlgorithmIdentifier, contentEncryptionAlgorithm: final AlgorithmIdentifier, senderPublicKey: SubjectPublicKeyInfo, userKeyingMaterial: ASN1OctetString, encryptedContentKey: Array<Int8>): RecipientOperator {
    let secretKey: Key = extractSecretKey(keyEncryptionAlgorithm, contentEncryptionAlgorithm, senderPublicKey, userKeyingMaterial, encryptedContentKey)
    final Cipher dataCipher = contentHelper.createContentCipher(secretKey, contentEncryptionAlgorithm)
    return new RecipientOperator(new CMSInputAEADDecryptor(contentEncryptionAlgorithm, dataCipher))
    }

}