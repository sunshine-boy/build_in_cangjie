// JceKTSKeyTransAuthenticatedRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKTSKeyTransAuthenticatedRecipient
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::cms::KeyTransRecipientId
use bouncycastle::cms::RecipientOperator
use bouncycastle::jcajce::io::MacOutputStream
use bouncycastle::operator::GenericKey
use bouncycastle::operator::MacCalculator
use bouncycastle::operator::jcajce::JceGenericKey
use javax::crypto::Mac
use std::io
use std::security

class for {

    public func getRecipientOperator(keyEncryptionAlgorithm: AlgorithmIdentifier, contentMacAlgorithm: final AlgorithmIdentifier, encryptedContentEncryptionKey: Array<Int8>): RecipientOperator {
    final Key secretKey = extractSecretKey(keyEncryptionAlgorithm, contentMacAlgorithm, encryptedContentEncryptionKey)
    final Mac dataMac = contentHelper.createContentMac(secretKey, contentMacAlgorithm)
    return new RecipientOperator(new MacCalculator()        {
            public AlgorithmIdentifier getAlgorithmIdentifier()
            {
                return contentMacAlgorithm;
            }

            public GenericKey getKey()
            {
                return new JceGenericKey(contentMacAlgorithm, secretKey);
            }

            public OutputStream getOutputStream()
            {
                return new MacOutputStream(dataMac);
            }

            public byte[] getMac()
            {
                return dataMac.doFinal();
            }
        }
    )
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return contentMacAlgorithm
    }

    public func getKey(): GenericKey {
    return JceGenericKey(contentMacAlgorithm, secretKey)
    }

    public func getOutputStream(): OutputStream {
    return MacOutputStream(dataMac)
    }

    public func getMac(): Array<Int8> {
    return dataMac.doFinal()
    }

}