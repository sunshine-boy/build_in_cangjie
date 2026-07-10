// JcaTlsRSAEncryptor.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsRSAEncryptor
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::TlsEncryptor
use javax::crypto::Cipher
use javax::crypto::spec::SecretKeySpec
use std::io
use std::security

class JcaTlsRSAEncryptor {

    public func encrypt(input: Array<Int8>, inOff: Int64, length: Int64): Array<Int8> {
    try        {
            Cipher c = crypto.createRSAEncryptionCipher();
            // try wrap mode first - strictly speaking this is the correct one to use.
            try
            {
                c.init(Cipher.WRAP_MODE, pubKeyRSA, crypto.getSecureRandom());
                return c.wrap(new SecretKeySpec(input, inOff, length, "TLS"));
            }
            catch (Exception e)
            {
                try
                {
                    // okay, maybe the provider does not support wrap mode.
                    c.init(Cipher.ENCRYPT_MODE, pubKeyRSA, crypto.getSecureRandom());
                    return c.doFinal(input, inOff, length);
                }
                catch (Exception ex)
                {
                    // okay, if we get here let's rethrow the original one.
                    throw new TlsFatalAlert(AlertDescription.internal_error, e);
                }
            }
        }
        catch (GeneralSecurityException e)
        {
            /*
             * This should never happen, only during decryption.
             */
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

}