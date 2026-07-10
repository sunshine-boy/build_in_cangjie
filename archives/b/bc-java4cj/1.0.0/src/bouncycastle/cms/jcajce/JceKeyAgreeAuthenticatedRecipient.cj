// JceKeyAgreeAuthenticatedRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKeyAgreeAuthenticatedRecipient
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cms::CMSException
use bouncycastle::cms::RecipientOperator
use bouncycastle::jcajce::io::MacOutputStream
use bouncycastle::operator::GenericKey
use bouncycastle::operator::MacCalculator
use bouncycastle::operator::jcajce::JceGenericKey
use javax::crypto::Mac
use std::io
use std::security

class JceKeyAgreeAuthenticatedRecipient {

    public func getRecipientOperator(keyEncryptionAlgorithm: AlgorithmIdentifier, contentMacAlgorithm: final AlgorithmIdentifier, senderPublicKey: SubjectPublicKeyInfo, userKeyingMaterial: ASN1OctetString, encryptedContentKey: Array<Int8>): RecipientOperator {
    final Key secretKey = extractSecretKey(keyEncryptionAlgorithm, contentMacAlgorithm, senderPublicKey, userKeyingMaterial, encryptedContentKey)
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