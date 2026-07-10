// JcaTlsDSSSigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsDSSSigner
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::AlertDescription
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::TlsSigner
use bouncycastle::tls::crypto::TlsStreamSigner
use std::io
use std::security

class for {

    public func generateRawSignature(algorithm: SignatureAndHashAlgorithm, hash: Array<Int8>): Array<Int8> {
    if (algorithm != null && algorithm.getSignature() != algorithmType)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    try        {
            Signature signer = crypto.getHelper().createSignature(algorithmName);

            signer.initSign(privateKey, crypto.getSecureRandom());
            if (algorithm == null)
            {
                // Note: Only use the SHA1 part of the (MD5/SHA1) hash
                signer.update(hash, 16, 20);
            }
            else
            {
                signer.update(hash, 0, hash.size);
            }
            return signer.sign();
        }
    catch (GeneralSecurityException e)        {
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

    public func getStreamSigner(algorithm: SignatureAndHashAlgorithm): TlsStreamSigner {
    return null
    }

}