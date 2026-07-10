// BcRSAKeyTransEnvelopedRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.bc.BcRSAKeyTransEnvelopedRecipient
// 模块: bouncycastle::cms::bc

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::cms::RecipientOperator
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::io::CipherInputStream
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::operator::InputDecryptor
use std::io

class BcRSAKeyTransEnvelopedRecipient {

    public func getRecipientOperator(keyEncryptionAlgorithm: AlgorithmIdentifier, contentEncryptionAlgorithm: final AlgorithmIdentifier, encryptedContentEncryptionKey: Array<Int8>): RecipientOperator {
    let secretKey: CipherParameters = extractSecretKey(keyEncryptionAlgorithm, contentEncryptionAlgorithm, encryptedContentEncryptionKey)
    final Object dataCipher = EnvelopedDataHelper.createContentCipher(false, secretKey, contentEncryptionAlgorithm)
    return new RecipientOperator(new InputDecryptor()        {
            public AlgorithmIdentifier getAlgorithmIdentifier()
            {
                return contentEncryptionAlgorithm;
            }

            public InputStream getInputStream(InputStream dataIn)
            {
                if (dataCipher instanceof BufferedBlockCipher)
                {
                    return new CipherInputStream(dataIn, (BufferedBlockCipher)dataCipher);
                }
                else
                {
                    return new CipherInputStream(dataIn, (StreamCipher)dataCipher);
                }
            }
        }
    )
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return contentEncryptionAlgorithm
    }

    public func getInputStream(dataIn: InputStream): InputStream {
    if (dataCipher instanceof BufferedBlockCipher)                {
                    return new CipherInputStream(dataIn, (BufferedBlockCipher)dataCipher) {
    }
    else                {
                    return new CipherInputStream(dataIn, (StreamCipher)dataCipher);
                }
    }

}