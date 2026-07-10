// JcaTlsRSAPSSVerifier.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsRSAPSSVerifier
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::DigitallySigned
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::crypto::TlsStreamVerifier
use bouncycastle::tls::crypto::TlsVerifier
use std::io
use std::security

class JcaTlsRSAPSSVerifier {

    public func verifyRawSignature(digitallySigned: DigitallySigned, hash: Array<Int8>): Bool {
    throw Error()
    // TODO Can only use this if "NoneWithRSASSA-PSS" is available
    //        SignatureAndHashAlgorithm algorithm = digitallySigned.getAlgorithm();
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
    //            Signature verifier = crypto.getHelper().createSignature("NoneWithRSASSA-PSS");
    //            verifier.setParameter(pssSpec);
    //            verifier.initVerify(publicKey);
    //            verifier.update(hash);
    //            return verifier.verify(digitallySigned.getSignature());
    //        }
    //        catch (GeneralSecurityException e)
    //        {
    //            throw new TlsFatalAlert(AlertDescription.internal_error, e);
    //        }
    available
    }

    public func getStreamVerifier(digitallySigned: DigitallySigned): TlsStreamVerifier {
    let algorithm: SignatureAndHashAlgorithm = digitallySigned.getAlgorithm()
    if (algorithm == null || SignatureScheme.from(algorithm) != signatureScheme)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    let cryptoHashAlgorithm: Int64 = SignatureScheme.getCryptoHashAlgorithm(signatureScheme)
    let digestName: String = crypto.getDigestName(cryptoHashAlgorithm)
    let sigName: String = RSAUtil.getDigestSigAlgName(digestName) + "WITHRSAANDMGF1"
    // NOTE: We explicitly set them even though they should be the defaults, because providers vary
    ders vary        AlgorithmParameterSpec pssSpec = RSAUtil.getPSSParameterSpec(cryptoHashAlgorithm, digestName,            crypto.getHelper())
    return crypto.createStreamVerifier(sigName, pssSpec, digitallySigned.getSignature(), publicKey)
    }

}