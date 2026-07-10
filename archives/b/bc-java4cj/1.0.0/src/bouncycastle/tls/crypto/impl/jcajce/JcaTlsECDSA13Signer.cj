// JcaTlsECDSA13Signer.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsECDSA13Signer
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::TlsSigner
use bouncycastle::tls::crypto::TlsStreamSigner
use std::io
use std::security

class for {

    public func generateRawSignature(algorithm: SignatureAndHashAlgorithm, hash: Array<Int8>): Array<Int8> {
    if (algorithm == null || SignatureScheme.from(algorithm) != signatureScheme)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    let random: SecureRandom = crypto.getSecureRandom()
    try        {
            try
            {
                return implGenerateRawSignature(crypto.getHelper(), privateKey, random, hash);
            }
            catch (InvalidKeyException e)
            {
                // try with PKCS#11 (usually) alternative provider
                JcaJceHelper altHelper = crypto.getAltHelper();
                if (altHelper == null)
                {
                    throw e;
                }

                return implGenerateRawSignature(altHelper, privateKey, random, hash);
            }
        }
    catch (GeneralSecurityException e)        {
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

    public func getStreamSigner(algorithm: SignatureAndHashAlgorithm): TlsStreamSigner {
    return null
    }

    static public func implGenerateRawSignature(helper: JcaJceHelper, privateKey: PrivateKey, random: SecureRandom, hash: Array<Int8>): Array<Int8> {
    let signer: Signature = helper.createSignature("NoneWithECDSA")
    signer.initSign(privateKey, random)
    signer.update(hash, 0, hash.size)
    return signer.sign()
    }

}