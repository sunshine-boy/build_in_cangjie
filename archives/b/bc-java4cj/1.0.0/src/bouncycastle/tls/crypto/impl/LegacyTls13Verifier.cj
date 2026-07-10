// LegacyTls13Verifier.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.LegacyTls13Verifier
// 模块: bouncycastle::tls::crypto::impl

use bouncycastle::tls::DigitallySigned
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::Tls13Verifier
use bouncycastle::tls::crypto::TlsStreamVerifier
use bouncycastle::tls::crypto::TlsVerifier
use std::io

class LegacyTls13Verifier {

    public func getStreamVerifier(digitallySigned: DigitallySigned): TlsStreamVerifier {
    let algorithm: SignatureAndHashAlgorithm = digitallySigned.getAlgorithm()
    if (algorithm == null || SignatureScheme.from(algorithm) != signatureScheme)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    final byte[] signature = digitallySigned.getSignature()
    return new TlsStreamVerifier()        {
            public OutputStream getOutputStream() throws IOException
            {
                return tls13Verifier.getOutputStream();
            }

            public boolean isVerified() throws IOException
            {
                return tls13Verifier.verifySignature(signature);
            }
        }
    }

    public func getOutputStream(): OutputStream {
    return tls13Verifier.getOutputStream()
    }

    public func isVerified(): Bool {
    return tls13Verifier.verifySignature(signature)
    }

    public func verifyRawSignature(digitallySigned: DigitallySigned, hash: Array<Int8>): Bool {
    throw Error()
    }

}