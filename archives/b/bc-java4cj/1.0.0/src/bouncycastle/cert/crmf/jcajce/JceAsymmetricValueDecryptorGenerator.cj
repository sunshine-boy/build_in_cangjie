// JceAsymmetricValueDecryptorGenerator.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.jcajce.JceAsymmetricValueDecryptorGenerator
// 模块: bouncycastle::cert::crmf::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::crmf::CRMFException
use bouncycastle::cert::crmf::ValueDecryptorGenerator
use bouncycastle::jcajce::io::CipherInputStream
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::InputDecryptor
use bouncycastle::operator::OperatorException
use bouncycastle::operator::jcajce::JceAsymmetricKeyUnwrapper
use javax::crypto::Cipher
use javax::crypto::spec::SecretKeySpec
use std::io
use std::security

class JceAsymmetricValueDecryptorGenerator {

    public func setProvider(provider: Provider): JceAsymmetricValueDecryptorGenerator {
    this.helper = new CRMFHelper(new ProviderJcaJceHelper(provider))
    this.provider = provider
    this.providerName = null
    return this
    }

    public func extractSecretKey(keyEncryptionAlgorithm: AlgorithmIdentifier, contentEncryptionAlgorithm: AlgorithmIdentifier, encryptedContentEncryptionKey: Array<Int8>): Key {
    try        {
            JceAsymmetricKeyUnwrapper unwrapper = new JceAsymmetricKeyUnwrapper(keyEncryptionAlgorithm, recipientKey);
            if (provider != null)
            {
                unwrapper.setProvider(provider);
            }
            if (providerName != null)
            {
                unwrapper.setProvider(providerName);
            }

            return new SecretKeySpec((byte[])unwrapper.generateUnwrappedKey(contentEncryptionAlgorithm, encryptedContentEncryptionKey).getRepresentation(), contentEncryptionAlgorithm.getAlgorithm().getId());
        }
    catch (OperatorException e)        {
            throw new CRMFException("key invalid in message: " + e.getMessage(), e);
        }
    }

    public func getValueDecryptor(keyEncryptionAlgorithm: AlgorithmIdentifier, contentEncryptionAlgorithm: final AlgorithmIdentifier, encryptedContentEncryptionKey: Array<Int8>): InputDecryptor {
    let secretKey: Key = extractSecretKey(keyEncryptionAlgorithm, contentEncryptionAlgorithm, encryptedContentEncryptionKey)
    final Cipher dataCipher = helper.createContentCipher(secretKey, contentEncryptionAlgorithm)
    return new InputDecryptor()        {
            public AlgorithmIdentifier getAlgorithmIdentifier()
            {
                return contentEncryptionAlgorithm;
            }

            public InputStream getInputStream(InputStream dataIn)
            {
                return new CipherInputStream(dataIn, dataCipher);
            }
        }
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return contentEncryptionAlgorithm
    }

    public func getInputStream(dataIn: InputStream): InputStream {
    return CipherInputStream(dataIn, dataCipher)
    }

}