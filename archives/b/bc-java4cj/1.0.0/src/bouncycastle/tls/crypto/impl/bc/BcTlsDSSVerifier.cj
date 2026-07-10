// BcTlsDSSVerifier.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsDSSVerifier
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::DSA
use bouncycastle::crypto::Signer
use bouncycastle::crypto::digests::NullDigest
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::signers::DSADigestSigner
use bouncycastle::tls::DigitallySigned
use bouncycastle::tls::SignatureAndHashAlgorithm

class for {

    public func verifyRawSignature(digitallySigned: DigitallySigned, hash: Array<Int8>): Bool {
    let algorithm: SignatureAndHashAlgorithm = digitallySigned.getAlgorithm()
    if (algorithm != null && algorithm.getSignature() != getSignatureAlgorithm())        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    let signer: Signer = new DSADigestSigner(createDSAImpl(), new NullDigest())
    signer.init(false, publicKey)
    if (algorithm == null)        {
            // Note: Only use the SHA1 part of the (MD5/SHA1) hash
            signer.update(hash, 16, 20) {
    }
    else        {
            signer.update(hash, 0, hash.size);
        }
    return signer.verifySignature(digitallySigned.getSignature())
    }

}