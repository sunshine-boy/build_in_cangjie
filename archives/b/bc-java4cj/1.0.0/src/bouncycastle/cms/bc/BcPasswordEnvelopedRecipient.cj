// BcPasswordEnvelopedRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.bc.BcPasswordEnvelopedRecipient
// 模块: bouncycastle::cms::bc

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::cms::RecipientOperator
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::io::CipherInputStream
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::operator::InputDecryptor
use std::io

class BcPasswordEnvelopedRecipient {

    public func getRecipientOperator(keyEncryptionAlgorithm: AlgorithmIdentifier, contentEncryptionAlgorithm: final AlgorithmIdentifier, derivedKey: Array<Int8>, encryptedContentEncryptionKey: Array<Int8>): RecipientOperator {
    let secretKey: KeyParameter = extractSecretKey(keyEncryptionAlgorithm, contentEncryptionAlgorithm, derivedKey, encryptedContentEncryptionKey)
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
                    return new CipherInputStream(dataOut, (BufferedBlockCipher)dataCipher);
                }
                else
                {
                    return new CipherInputStream(dataOut, (StreamCipher)dataCipher);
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
                    return new CipherInputStream(dataOut, (BufferedBlockCipher)dataCipher) {
    }
    else                {
                    return new CipherInputStream(dataOut, (StreamCipher)dataCipher);
                }
    }

}