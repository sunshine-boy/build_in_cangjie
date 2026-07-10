// MlsCipherSuite.cj — 自动翻译
// 源: org.bouncycastle.mls.crypto.MlsCipherSuite
// 模块: bouncycastle::mls::crypto

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::hpke::HPKE
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::mls::codec::MLSOutputStream
use bouncycastle::mls::crypto::bc::BcMlsAead
use bouncycastle::mls::crypto::bc::BcMlsKdf
use bouncycastle::mls::crypto::bc::BcMlsSigner
use std::io

class MlsCipherSuite {

    public func writeTo(stream: MLSOutputStream) {
    stream.writeOpaque(label)
    stream.writeOpaque(content)
    }

    static public func getSuite(id: Int16): MlsCipherSuite {
    match (id)        {
        case MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519:
            return BCMLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        case MLS_128_DHKEMP256_AES128GCM_SHA256_P256:
            return BCMLS_128_DHKEMP256_AES128GCM_SHA256_P256;
        case MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519:
            return BCMLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
        case MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448:
            return BCMLS_256_DHKEMX448_AES256GCM_SHA512_Ed448;
        case MLS_256_DHKEMP521_AES256GCM_SHA512_P521:
            return BCMLS_256_DHKEMP521_AES256GCM_SHA512_P521;
        case MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448:
            return BCMLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448;
        case MLS_256_DHKEMP384_AES256GCM_SHA384_P384:
            return BCMLS_256_DHKEMP384_AES256GCM_SHA384_P384;
        default:
            throw new Exception("Unkown ciphersuite id") {
    }
    }

    public func getSuiteID(): Int16 {
    return suiteID
    }

    public func generateSignatureKeyPair(): AsymmetricCipherKeyPair {
    return signer.generateSignatureKeyPair()
    }

    public func serializeSignaturePublicKey(key: AsymmetricKeyParameter): Array<Int8> {
    return signer.serializePublicKey(key)
    }

    public func serializeSignaturePrivateKey(key: AsymmetricKeyParameter): Array<Int8> {
    return signer.serializePrivateKey(key)
    }

    public func deserializeSignaturePrivateKey(priv: Array<Int8>): AsymmetricCipherKeyPair {
    return signer.deserializePrivateKey(priv)
    }

    public func signWithLabel(priv: Array<Int8>, label: String, content: Array<Int8>): Array<Int8> {
    return signer.signWithLabel(priv, label, content)
    }

    public func verifyWithLabel(pub: Array<Int8>, label: String, content: Array<Int8>, signature: Array<Int8>): Bool {
    return signer.verifyWithLabel(pub, label, content, signature)
    }

    public func refHash(value: Array<Int8>, label: String): Array<Int8> {
    let refhash: RefHash = new MlsCipherSuite.RefHash(label.getBytes(StandardCharsets.UTF_8), value)
    let refhashBytes: Array<Int8> = MLSOutputStream.encode(refhash)
    //            return expand(out, getHashLength());
    let out: Array<Int8> = Array<Int8>(kdf.getHashLength())
    digest.update(refhashBytes, 0, refhashBytes.size)
    digest.doFinal(out, 0)
    return out
    }

    public func hash(value: Array<Int8>): Array<Int8> {
    let out: Array<Int8> = Array<Int8>(kdf.getHashLength())
    digest.update(value, 0, value.size)
    digest.doFinal(out, 0)
    return out
    }

    public func decryptWithLabel(priv: Array<Int8>, label: String, context: Array<Int8>, kem_output: Array<Int8>, ciphertext: Array<Int8>): Array<Int8> {
    let encryptContext: GenericContent = GenericContent(label, context)
    let encryptContextBytes: Array<Int8> = MLSOutputStream.encode(encryptContext)
    let kp: AsymmetricCipherKeyPair = hpke.deserializePrivateKey(priv, null)
    return hpke.open(kem_output, kp, encryptContextBytes, "".getBytes(), ciphertext, null, null, null)
    }

    public func getHPKE(): HPKE {
    return hpke
    }

    public func getKDF(): MlsKdf {
    return kdf
    }

    public func getAEAD(): MlsAead {
    return aead
    }

}