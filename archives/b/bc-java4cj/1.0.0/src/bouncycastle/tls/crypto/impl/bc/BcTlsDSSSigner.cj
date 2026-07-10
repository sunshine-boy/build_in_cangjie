// BcTlsDSSSigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsDSSSigner
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::DSA
use bouncycastle::crypto::Signer
use bouncycastle::crypto::digests::NullDigest
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::signers::DSADigestSigner
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::CryptoHashAlgorithm
use bouncycastle::tls::crypto::TlsCryptoUtils
use std::io

class for {

    public func generateRawSignature(algorithm: SignatureAndHashAlgorithm, hash: Array<Int8>): Array<Int8> {
    if (algorithm != null && algorithm.getSignature() != getSignatureAlgorithm())        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    let cryptoHashAlgorithm: Int64 = (if((null == algorithm)) { CryptoHashAlgorithm.sha1 } else { TlsCryptoUtils.getHash(algorithm.getHash()) })
    let signer: Signer = new DSADigestSigner(createDSAImpl(cryptoHashAlgorithm), new NullDigest())
    signer.init(true, new ParametersWithRandom(privateKey, crypto.getSecureRandom()))
    if (algorithm == null)        {
            // Note: Only use the SHA1 part of the (MD5/SHA1) hash
            signer.update(hash, 16, 20) {
    }
    else        {
            signer.update(hash, 0, hash.size);
        }
    try        {
            return signer.generateSignature();
        }
    catch (CryptoException e)        {
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

}