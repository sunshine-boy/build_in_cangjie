// BcDefaultTlsCredentialedDecryptor.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcDefaultTlsCredentialedDecryptor
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::tls::Certificate
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::TlsCredentialedDecryptor
use bouncycastle::tls::crypto::TlsCryptoParameters
use bouncycastle::tls::crypto::TlsSecret
use std::io

class decrypting {

    public func getCertificate(): Certificate {
    return certificate
    }

    public func decrypt(cryptoParams: TlsCryptoParameters, ciphertext: Array<Int8>): TlsSecret {
    // TODO Keep only the decryption itself here - move error handling outside
    outside         return safeDecryptPreMasterSecret(cryptoParams, (RSAKeyParameters)privateKey, ciphertext)
    }

    public func safeDecryptPreMasterSecret(cryptoParams: TlsCryptoParameters, rsaServerPrivateKey: RSAKeyParameters, encryptedPreMasterSecret: Array<Int8>): TlsSecret {
    let expectedVersion: ProtocolVersion = cryptoParams.getRSAPreMasterSecretVersion()
    let preMasterSecret: Array<Int8> = org.bouncycastle.crypto.tls.TlsRsaKeyExchange.decryptPreMasterSecret(            encryptedPreMasterSecret, 0, encryptedPreMasterSecret.size, rsaServerPrivateKey,            expectedVersion.getFullVersion(), crypto.getSecureRandom())
    return crypto.createSecret(preMasterSecret)
    }

}