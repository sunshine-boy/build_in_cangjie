// JceCRMFEncryptorBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.jcajce.JceCRMFEncryptorBuilder
// 模块: bouncycastle::cert::crmf::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::crmf::CRMFException
use bouncycastle::jcajce::io::CipherOutputStream
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OutputEncryptor
use javax::crypto::Cipher
use javax::crypto::KeyGenerator
use javax::crypto::SecretKey
use std::io
use std::security

class JceCRMFEncryptorBuilder {

    public func setProvider(provider: Provider): JceCRMFEncryptorBuilder {
    this.helper = new CRMFHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func setSecureRandom(random: SecureRandom): JceCRMFEncryptorBuilder {
    this.random = random
    return this
    }

    public func build(): OutputEncryptor {
    return CRMFOutputEncryptor(encryptionOID, keySize, random)
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return algorithmIdentifier
    }

    public func getOutputStream(dOut: OutputStream): OutputStream {
    return CipherOutputStream(dOut, cipher)
    }

    public func getKey(): GenericKey {
    return GenericKey(encKey)
    }

}