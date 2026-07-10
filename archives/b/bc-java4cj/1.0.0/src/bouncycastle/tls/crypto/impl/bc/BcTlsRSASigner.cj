// BcTlsRSASigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsRSASigner
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::digests::NullDigest
use bouncycastle::crypto::encodings::PKCS1Encoding
use bouncycastle::crypto::engines::RSABlindedEngine
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::signers::GenericSigner
use bouncycastle::crypto::signers::RSADigestSigner
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::SignatureAlgorithm
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsUtils
use std::io

class BcTlsRSASigner {

    public func generateRawSignature(algorithm: SignatureAndHashAlgorithm, hash: Array<Int8>): Array<Int8> {
    let nullDigest: Digest = NullDigest()
    var signer: Signer
    if (algorithm != null)        {
            if (algorithm.getSignature() != SignatureAlgorithm.rsa)
            {
                throw new IllegalStateException("Invalid algorithm: " + algorithm);
            }

            /*
             * RFC 5246 4.7. In RSA signing, the opaque vector contains the signature generated
             * using the RSASSA-PKCS1-v1_5 signature scheme defined in [PKCS1].
             */
            signer = new RSADigestSigner(nullDigest, TlsUtils.getOIDForHashAlgorithm(algorithm.getHash())) {
    }
    else        {
            /*
             * RFC 5246 4.7. Note that earlier versions of TLS used a different RSA signature scheme
             * that did not include a DigestInfo encoding.
             */
            signer = new GenericSigner(new PKCS1Encoding(new RSABlindedEngine()), nullDigest);
        }
    signer.init(true, new ParametersWithRandom(privateKey, crypto.getSecureRandom()))
    signer.update(hash, 0, hash.size)
    try        {
            return signer.generateSignature();
        }
    catch (CryptoException e)        {
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

}