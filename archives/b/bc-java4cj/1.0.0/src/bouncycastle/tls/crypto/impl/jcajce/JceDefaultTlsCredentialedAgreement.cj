// JceDefaultTlsCredentialedAgreement.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceDefaultTlsCredentialedAgreement
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::Certificate
use bouncycastle::tls::TlsCredentialedAgreement
use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsCryptoException
use bouncycastle::tls::crypto::TlsSecret
use javax::crypto::interfaces::DHPrivateKey
use std::io
use std::security

interface generating {

    static public func getAgreementAlgorithm(privateKey: PrivateKey): String {
    if ((privateKey is DHPrivateKey)) {
        return "DH"
    }
    if (ECUtil.isECPrivateKey(privateKey)) {
        return "ECDH"
    }
    throw new IllegalArgumentException("'privateKey' type not supported: " + privateKey.type.getName())
    }

    public func getCertificate(): Certificate {
    return certificate
    }

    public func generateAgreement(peerCertificate: TlsCertificate): TlsSecret {
    try        {
            /*
             * RFC 4492 5.10. Note that this octet string (Z in IEEE 1363 terminology) as output by
             * FE2OSP, the Field Element to Octet String Conversion Primitive, has constant length
             * for any given field; leading zeros found in this octet string MUST NOT be truncated.
             *
             * RFC 5246 8.1.2. Leading bytes of Z that contain all zero bits are stripped before it
             * is used as the pre_master_secret.
             * 
             * We use the convention established by the JSSE to signal these requirements by asking
             * for "TlsPremasterSecret".
             */
            PublicKey publicKey = JcaTlsCertificate.convert(crypto, peerCertificate).getPublicKey();

            byte[] secret = crypto.calculateKeyAgreement(agreementAlgorithm, privateKey, publicKey, "TlsPremasterSecret");

            return crypto.adoptLocalSecret(secret);
        }
    catch (GeneralSecurityException e)        {
            throw new TlsCryptoException("unable to perform agreement", e);
        }
    }

}