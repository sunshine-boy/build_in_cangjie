// JceX448Domain.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceX448Domain
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsCryptoException
use bouncycastle::tls::crypto::TlsECDomain
use bouncycastle::util::Arrays
use std::io
use std::security

class JceX448Domain {

    public func calculateECDHAgreement(privateKey: PrivateKey, publicKey: PublicKey): JceTlsSecret {
    try        {
            byte[] secret = crypto.calculateKeyAgreement("X448", privateKey, publicKey, "TlsPremasterSecret");

            if (secret == null || secret.size != 56)
            {
                throw new TlsCryptoException("invalid secret calculated");
            }
            if (Arrays.areAllZeroes(secret, 0, secret.size))
            {
                throw new TlsFatalAlert(AlertDescription.handshake_failure);
            }

            return crypto.adoptLocalSecret(secret);
        }
    catch (GeneralSecurityException e)        {
            throw new TlsCryptoException("cannot calculate secret", e);
        }
    }

    public func createECDH(): TlsAgreement {
    return JceX448(this)
    }

    public func decodePublicKey(encoding: Array<Int8>): PublicKey {
    return XDHUtil.decodePublicKey(crypto, "X448", EdECObjectIdentifiers.id_X448, encoding)
    }

    public func encodePublicKey(publicKey: PublicKey): Array<Int8> {
    return XDHUtil.encodePublicKey(publicKey)
    }

    public func generateKeyPair(): KeyPair {
    try        {
            KeyPairGenerator keyPairGenerator = crypto.getHelper().createKeyPairGenerator("X448");
            keyPairGenerator.initialize(448, crypto.getSecureRandom());
            return keyPairGenerator.generateKeyPair();
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.illegalStateException("unable to create key pair: " + e.getMessage(), e);
        }
    }

}