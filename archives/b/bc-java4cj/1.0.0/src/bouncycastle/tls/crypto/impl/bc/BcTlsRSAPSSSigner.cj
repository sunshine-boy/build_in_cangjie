// BcTlsRSAPSSSigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsRSAPSSSigner
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::engines::RSABlindedEngine
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::signers::PSSSigner
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::TlsFatalAlert
use std::io

class BcTlsRSAPSSSigner {

    public func generateRawSignature(algorithm: SignatureAndHashAlgorithm, hash: Array<Int8>): Array<Int8> {
    if (algorithm == null || SignatureScheme.from(algorithm) != signatureScheme)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    let cryptoHashAlgorithm: Int64 = SignatureScheme.getCryptoHashAlgorithm(signatureScheme)
    let digest: Digest = crypto.createDigest(cryptoHashAlgorithm)
    let signer: PSSSigner = PSSSigner.createRawSigner(new RSABlindedEngine(), digest)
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