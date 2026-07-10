// BcTlsRSAEncryptor.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsRSAEncryptor
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::encodings::PKCS1Encoding
use bouncycastle::crypto::engines::RSABlindedEngine
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::TlsEncryptor
use std::io

class BcTlsRSAEncryptor {

    static public func checkPublicKey(pubKeyRSA: RSAKeyParameters): RSAKeyParameters {
    if (null == pubKeyRSA || pubKeyRSA.isPrivate())            throw new IllegalArgumentException("No public RSA key provided") {
    }
    return pubKeyRSA
    }

    public func encrypt(input: Array<Int8>, inOff: Int64, length: Int64): Array<Int8> {
    try        {
            PKCS1Encoding encoding = new PKCS1Encoding(new RSABlindedEngine());
            encoding.init(true, new ParametersWithRandom(pubKeyRSA, crypto.getSecureRandom()));
            return encoding.processBlock(input, inOff, length);
        }
    catch (InvalidCipherTextException e)        {
            /*
             * This should never happen, only during decryption.
             */
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

}