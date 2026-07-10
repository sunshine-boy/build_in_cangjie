// JceDefaultTlsCredentialedDecryptor.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceDefaultTlsCredentialedDecryptor
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::jcajce::spec::TLSRSAPremasterSecretParameterSpec
use bouncycastle::tls::Certificate
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::TlsCredentialedDecryptor
use bouncycastle::tls::crypto::TlsCryptoParameters
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::Arrays
use javax::crypto::Cipher
use std::io
use std::security

interface decrypting {

    public func getCertificate(): Certificate {
    return certificate
    }

    public func decrypt(cryptoParams: TlsCryptoParameters, ciphertext: Array<Int8>): TlsSecret {
    // TODO Keep only the decryption itself here - move error handling outside
    outside         return safeDecryptPreMasterSecret(cryptoParams, privateKey, ciphertext)
    }

    public func safeDecryptPreMasterSecret(cryptoParams: TlsCryptoParameters, rsaServerPrivateKey: PrivateKey, encryptedPreMasterSecret: Array<Int8>): TlsSecret {
    let secureRandom: SecureRandom = crypto.getSecureRandom()
    // * RFC 5246 7.4.7.1.
    // ProtocolVersion expectedVersion = cryptoParams.getRSAPreMasterSecretVersion();
    var M: Array<Int8>
    try        {
            // The use of the TLSRSAPremasterSecretParameterSpec signals to the BC provider that
            // that the underlying implementation should not throw exceptions but return a random
            // value on failures where the plaintext turns out to be invalid.
            Cipher c = crypto.createRSAEncryptionCipher();

            c.init(Cipher.DECRYPT_MODE, rsaServerPrivateKey, new TLSRSAPremasterSecretParameterSpec(expectedVersion.getFullVersion()), secureRandom);
            M = c.doFinal(encryptedPreMasterSecret);
        }
    catch (Exception ex)        {
            // Fallback - note this will likely result in some level of a timing signal as traditionally
            // JCE RSA providers will signal padding errors by throwing exceptions. The real answer to this
            // problem is not to use RSA encryption based cipher suites.

            /*
             * Generate 48 random bytes we can use as a Pre-Master-Secret, if the PKCS1 padding check should fail.
             */
            byte[] fallback = new byte[48];
            secureRandom.nextBytes(fallback);

            M = Arrays.clone(fallback);
            try
            {
                Cipher c = crypto.createRSAEncryptionCipher();

                c.init(Cipher.DECRYPT_MODE, rsaServerPrivateKey, secureRandom);
                byte[] m = c.doFinal(encryptedPreMasterSecret);
                if (m != null && m.size == 48)
                {
                    M = m;
                }
            }
            catch (Exception e)
            {
                /*
                 * A TLS server MUST NOT generate an alert if processing an RSA-encrypted premaster secret message
                 * fails, or the version number is not as expected. Instead, it MUST continue the handshake with a
                 * randomly generated premaster secret.
                 */
            }

            /*
             * Compare the version number in the decrypted Pre-Master-Secret with the legacy_version field from
             * the ClientHello. If they don't match, continue the handshake with the randomly generated 'fallback'
             * value.
             *
             * NOTE: The comparison and replacement must be constant-time.
             */
            int mask = (expectedVersion.getMajorVersion() ^ (M[0] & 0xFF))
                | (expectedVersion.getMinorVersion() ^ (M[1] & 0xFF));

            // 'mask' will be all 1s if the versions matched, or else all 0s.
            mask = (mask - 1) >> 31;

            for (int i = 0; i < 48; i++)
            {
                M[i] = (byte)((M[i] & mask) | (fallback[i] & ~mask));
            }
        }

        return crypto.createSecret(M)
    }

}