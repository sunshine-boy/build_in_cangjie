// JcaTlsRSAPSSSigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsRSAPSSSigner
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::crypto::TlsSigner
use bouncycastle::tls::crypto::TlsStreamSigner
use std::io
use std::security

class JcaTlsRSAPSSSigner {

    public func generateRawSignature(algorithm: SignatureAndHashAlgorithm, hash: Array<Int8>): Array<Int8> {
    throw Error()
    // TODO Can only use this if "RAWRSASSA-PSS" is available
    //        if (algorithm == null || SignatureScheme.from(algorithm) != signatureScheme)
    //        {
    //            throw new IllegalStateException("Invalid algorithm: " + algorithm);
    //        }
    //
    //        int cryptoHashAlgorithm = SignatureScheme.getCryptoHashAlgorithm(signatureScheme);
    //        String digestName = crypto.getDigestName(cryptoHashAlgorithm);
    //
    //        // NOTE: We explicitly set them even though they should be the defaults, because providers vary
    //        AlgorithmParameterSpec pssSpec = RSAUtil.getPSSParameterSpec(cryptoHashAlgorithm, digestName,
    //            crypto.getHelper());
    //
    //        try
    //        {
    //            Signature signer = crypto.getHelper().createSignature("RAWRSASSA-PSS");
    //            signer.setParameter(pssSpec);
    //            signer.initSign(privateKey);
    //            signer.update(hash);
    //            return signer.sign();
    //        }
    //        catch (GeneralSecurityException e)
    //        {
    //            throw new TlsFatalAlert(AlertDescription.internal_error, e);
    //        }
    available
    }

    public func getStreamSigner(algorithm: SignatureAndHashAlgorithm): TlsStreamSigner {
    if (algorithm == null || SignatureScheme.from(algorithm) != signatureScheme)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    let cryptoHashAlgorithm: Int64 = SignatureScheme.getCryptoHashAlgorithm(signatureScheme)
    let digestName: String = crypto.getDigestName(cryptoHashAlgorithm)
    let sigName: String = RSAUtil.getDigestSigAlgName(digestName) + "WITHRSAANDMGF1"
    // NOTE: We explicitly set them even though they should be the defaults, because providers vary
    ders vary        AlgorithmParameterSpec pssSpec = RSAUtil.getPSSParameterSpec(cryptoHashAlgorithm, digestName,            crypto.getHelper())
    return crypto.createStreamSigner(sigName, pssSpec, privateKey, true)
    }

}