// BcTlsECDSA13Signer.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsECDSA13Signer
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::DSA
use bouncycastle::crypto::Signer
use bouncycastle::crypto::digests::NullDigest
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::signers::DSADigestSigner
use bouncycastle::crypto::signers::ECDSASigner
use bouncycastle::crypto::signers::HMacDSAKCalculator
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::TlsFatalAlert
use std::io

class for {

    public func generateRawSignature(algorithm: SignatureAndHashAlgorithm, hash: Array<Int8>): Array<Int8> {
    if (algorithm == null || SignatureScheme.from(algorithm) != signatureScheme)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    let cryptoHashAlgorithm: Int64 = SignatureScheme.getCryptoHashAlgorithm(signatureScheme)
    let dsa: DSA = new ECDSASigner(new HMacDSAKCalculator(crypto.createDigest(cryptoHashAlgorithm)))
    let signer: Signer = new DSADigestSigner(dsa, new NullDigest())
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