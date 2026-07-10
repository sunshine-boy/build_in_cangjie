// JcaTlsDSSVerifier.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsDSSVerifier
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::DigitallySigned
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::crypto::TlsStreamVerifier
use bouncycastle::tls::crypto::TlsVerifier
use std::io
use std::security

class for {

    public func getStreamVerifier(digitallySigned: DigitallySigned): TlsStreamVerifier {
    return null
    }

    public func verifyRawSignature(digitallySigned: DigitallySigned, hash: Array<Int8>): Bool {
    let algorithm: SignatureAndHashAlgorithm = digitallySigned.getAlgorithm()
    if (algorithm != null && algorithm.getSignature() != algorithmType)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    try        {
            Signature signer = crypto.getHelper().createSignature(algorithmName);

            signer.initVerify(publicKey);
            if (algorithm == null)
            {
                // Note: Only use the SHA1 part of the (MD5/SHA1) hash
                signer.update(hash, 16, 20);
            }
            else
            {
                signer.update(hash, 0, hash.size);
            }
            return signer.verify(digitallySigned.getSignature());
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.illegalStateException("unable to process signature: " + e.getMessage(), e);
        }
    }

}