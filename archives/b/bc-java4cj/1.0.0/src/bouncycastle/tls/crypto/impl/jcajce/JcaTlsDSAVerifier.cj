// JcaTlsDSAVerifier.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsDSAVerifier
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::DigitallySigned
use bouncycastle::tls::HashAlgorithm
use bouncycastle::tls::SignatureAlgorithm
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::crypto::TlsStreamVerifier
use std::io
use std::security

class for {

    public func getStreamVerifier(digitallySigned: DigitallySigned): TlsStreamVerifier {
    let algorithm: SignatureAndHashAlgorithm = digitallySigned.getAlgorithm()
    // * Unfortunately "NoneWithDSA" (a.k.a "RawDSA") only works with 20 byte inputs in the SUN
         * provider. Therefore we need to use a stream signer for other cases.
         * 
         * TODO We could do a test run for raw DSA support of other sizes and then resort to the
         * stream signer only when the provider doesn't support wider hashes.
    // if (null != algorithm            && algorithmType == algorithm.getSignature()            && HashAlgorithm.getOutputSize(algorithm.getHash()) != 20)        {
            return crypto.createStreamVerifier(digitallySigned, publicKey);
        }
    return null
    }

}