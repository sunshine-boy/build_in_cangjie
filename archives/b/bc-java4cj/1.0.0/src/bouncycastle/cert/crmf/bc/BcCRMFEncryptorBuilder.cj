// BcCRMFEncryptorBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.bc.BcCRMFEncryptorBuilder
// 模块: bouncycastle::cert::crmf::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::crmf::CRMFException
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::util::CipherFactory
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OutputEncryptor
use std::io
use std::security

class BcCRMFEncryptorBuilder {

    public func setSecureRandom(random: SecureRandom): BcCRMFEncryptorBuilder {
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
    return CipherFactory.createOutputStream(dOut, cipher)
    }

    public func getKey(): GenericKey {
    return new GenericKey(algorithmIdentifier, encKey.getKey())
    }

}