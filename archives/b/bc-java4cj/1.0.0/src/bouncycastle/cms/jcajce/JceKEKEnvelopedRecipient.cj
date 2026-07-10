// JceKEKEnvelopedRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKEKEnvelopedRecipient
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::cms::RecipientOperator
use bouncycastle::jcajce::io::CipherInputStream
use bouncycastle::operator::InputDecryptor
use javax::crypto::Cipher
use javax::crypto::SecretKey
use std::io
use std::security

class JceKEKEnvelopedRecipient {

    public func getRecipientOperator(keyEncryptionAlgorithm: AlgorithmIdentifier, contentEncryptionAlgorithm: final AlgorithmIdentifier, encryptedContentEncryptionKey: Array<Int8>): RecipientOperator {
    let secretKey: Key = extractSecretKey(keyEncryptionAlgorithm, contentEncryptionAlgorithm, encryptedContentEncryptionKey)
    final Cipher dataCipher = contentHelper.createContentCipher(secretKey, contentEncryptionAlgorithm)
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