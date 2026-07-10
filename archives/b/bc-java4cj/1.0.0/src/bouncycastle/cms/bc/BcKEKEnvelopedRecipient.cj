// BcKEKEnvelopedRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.bc.BcKEKEnvelopedRecipient
// 模块: bouncycastle::cms::bc

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::cms::RecipientOperator
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::operator::InputDecryptor
use bouncycastle::operator::bc::BcSymmetricKeyUnwrapper
use std::io

class BcKEKEnvelopedRecipient {

    public func getRecipientOperator(keyEncryptionAlgorithm: AlgorithmIdentifier, contentEncryptionAlgorithm: final AlgorithmIdentifier, encryptedContentEncryptionKey: Array<Int8>): RecipientOperator {
    let secretKey: KeyParameter = (extractSecretKey(keyEncryptionAlgorithm, contentEncryptionAlgorithm, encryptedContentEncryptionKey) as KeyParameter)
    final Object dataCipher = EnvelopedDataHelper.createContentCipher(false, secretKey, contentEncryptionAlgorithm)
    return new RecipientOperator(new InputDecryptor()        {
            public AlgorithmIdentifier getAlgorithmIdentifier()
            {
                return contentEncryptionAlgorithm;
            }

            public InputStream getInputStream(InputStream dataOut)
            {
                if (dataCipher instanceof BufferedBlockCipher)
                {
                    return new org.bouncycastle.crypto.io.CipherInputStream(dataOut, (BufferedBlockCipher)dataCipher);
                }
                else
                {
                    return new org.bouncycastle.crypto.io.CipherInputStream(dataOut, (StreamCipher)dataCipher);
                }
            }
        }
    )
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return contentEncryptionAlgorithm
    }

    public func getInputStream(dataOut: InputStream): InputStream {
    if (dataCipher instanceof BufferedBlockCipher)                {
                    return new org.bouncycastle.crypto.io.CipherInputStream(dataOut, (BufferedBlockCipher)dataCipher) {
    }
    else                {
                    return new org.bouncycastle.crypto.io.CipherInputStream(dataOut, (StreamCipher)dataCipher);
                }
    }

}