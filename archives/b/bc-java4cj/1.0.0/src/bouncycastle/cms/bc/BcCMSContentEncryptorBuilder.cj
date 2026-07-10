// BcCMSContentEncryptorBuilder.cj — 自动翻译
// 源: org.bouncycastle.cms.bc.BcCMSContentEncryptorBuilder
// 模块: bouncycastle::cms::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::modes::AEADBlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::util::CipherFactory
use bouncycastle::operator::DefaultSecretKeySizeProvider
use bouncycastle::operator::GenericKey
use bouncycastle::operator::MacCaptureStream
use bouncycastle::operator::OutputAEADEncryptor
use bouncycastle::operator::OutputEncryptor
use bouncycastle::operator::SecretKeySizeProvider
use std::io
use std::security

class BcCMSContentEncryptorBuilder {

    public func setSecureRandom(random: SecureRandom): BcCMSContentEncryptorBuilder {
    this.random = random
    return this
    }

    public func build(): OutputEncryptor {
    if (random == null)        {
            random = new SecureRandom() {
    }
    let keyGen: CipherKeyGenerator = helper.createKeyGenerator(encryptionOID, keySize, random)
    return build(keyGen.generateKey())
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

    public func getCipher(): AEADBlockCipher {
    if (!(cipher instanceof AEADBlockCipher))            {
                throw new IllegalArgumentException("Unable to create Authenticated Output Encryptor without Authenticaed Data cipher!") {
    }
    return (cipher as AEADBlockCipher)
    }

    public func getAADStream(): OutputStream {
    return AADStream(aeadCipher)
    }

    public func getMAC(): Array<Int8> {
    return macOut.getMac()
    }

    public func write(buf: Array<Int8>, off: Int64, len: Int64) {
    cipher.processAADBytes(buf, off, len)
    }

}