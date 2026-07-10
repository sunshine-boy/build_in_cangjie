// JcePasswordEnvelopedRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JcePasswordEnvelopedRecipient
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::cms::RecipientOperator
use bouncycastle::jcajce::io::CipherInputStream
use bouncycastle::operator::InputDecryptor
use javax::crypto::Cipher
use std::io
use std::security

class JcePasswordEnvelopedRecipient {

    public func getRecipientOperator(keyEncryptionAlgorithm: AlgorithmIdentifier, contentEncryptionAlgorithm: final AlgorithmIdentifier, derivedKey: Array<Int8>, encryptedContentEncryptionKey: Array<Int8>): RecipientOperator {
    let secretKey: Key = extractSecretKey(keyEncryptionAlgorithm, contentEncryptionAlgorithm, derivedKey, encryptedContentEncryptionKey)
    final Cipher dataCipher = helper.createContentCipher(secretKey, contentEncryptionAlgorithm)
    return new RecipientOperator(new InputDecryptor()        {
            public AlgorithmIdentifier getAlgorithmIdentifier()
            {
                return contentEncryptionAlgorithm;
            }

            public InputStream getInputStream(InputStream dataOut)
            {
                return new CipherInputStream(dataOut, dataCipher);
            }
        }
    )
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return contentEncryptionAlgorithm
    }

    public func getInputStream(dataOut: InputStream): InputStream {
    return CipherInputStream(dataOut, dataCipher)
    }

}