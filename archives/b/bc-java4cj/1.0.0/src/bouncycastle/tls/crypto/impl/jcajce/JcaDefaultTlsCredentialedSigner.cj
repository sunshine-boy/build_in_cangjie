// JcaDefaultTlsCredentialedSigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaDefaultTlsCredentialedSigner
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::Certificate
use bouncycastle::tls::DefaultTlsCredentialedSigner
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::crypto::TlsCryptoParameters
use bouncycastle::tls::crypto::TlsSigner
use std::security

interface for {

    static public func makeSigner(crypto: JcaTlsCrypto, privateKey: PrivateKey, certificate: Certificate, signatureAndHashAlgorithm: SignatureAndHashAlgorithm): TlsSigner {
    let algorithm: String = privateKey.getAlgorithm()
    var signer: TlsSigner
    // TODO We probably want better distinction b/w the rsa_pss_pss and rsa_pss_rsae cases here
    ases here        if (privateKey instanceof RSAPrivateKey            || "RSA".equalsIgnoreCase(algorithm)            || "RSASSA-PSS".equalsIgnoreCase(algorithm))        {
            if (signatureAndHashAlgorithm != null)
            {
                int signatureScheme = SignatureScheme.from(signatureAndHashAlgorithm);
                if (SignatureScheme.isRSAPSS(signatureScheme))
                {
                    return new JcaTlsRSAPSSSigner(crypto, privateKey, signatureScheme);
                }
            }

            signer = new JcaTlsRSASigner(crypto, privateKey);
        }
    else if (privateKey instanceof DSAPrivateKey            || "DSA".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsDSASigner(crypto, privateKey);
        }
    else if (ECUtil.isECPrivateKey(privateKey))        {
            if (signatureAndHashAlgorithm != null)
            {
                int signatureScheme = SignatureScheme.from(signatureAndHashAlgorithm);
                if (signatureScheme == SignatureScheme.sm2sig_sm3)
                {
                    return new JcaTlsSM2Signer(crypto, privateKey, signatureScheme);
                }
                if (SignatureScheme.isECDSA(signatureScheme))
                {
                    return new JcaTlsECDSA13Signer(crypto, privateKey, signatureScheme);
                }
            }

            signer = new JcaTlsECDSASigner(crypto, privateKey);
        }
    else if ("Ed25519".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsEd25519Signer(crypto, privateKey);
        }
    else if ("Ed448".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsEd448Signer(crypto, privateKey);
        }
    else if ("ML-DSA-44".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsMLDSASigner(crypto, privateKey, SignatureScheme.mldsa44);
        }
    else if ("ML-DSA-65".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsMLDSASigner(crypto, privateKey, SignatureScheme.mldsa65);
        }
    else if ("ML-DSA-87".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsMLDSASigner(crypto, privateKey, SignatureScheme.mldsa87);
        }
    else if ("SLH-DSA-SHA2-128S".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_sha2_128s);
        }
    else if ("SLH-DSA-SHA2-128F".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_sha2_128f);
        }
    else if ("SLH-DSA-SHA2-192S".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_sha2_192s);
        }
    else if ("SLH-DSA-SHA2-192F".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_sha2_192f);
        }
    else if ("SLH-DSA-SHA2-256S".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_sha2_256s);
        }
    else if ("SLH-DSA-SHA2-256F".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_sha2_256f);
        }
    else if ("SLH-DSA-SHAKE-128S".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_shake_128s);
        }
    else if ("SLH-DSA-SHAKE-128F".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_shake_128f);
        }
    else if ("SLH-DSA-SHAKE-192S".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_shake_192s);
        }
    else if ("SLH-DSA-SHAKE-192F".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_shake_192f);
        }
    else if ("SLH-DSA-SHAKE-256S".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_shake_256s);
        }
    else if ("SLH-DSA-SHAKE-256F".equalsIgnoreCase(algorithm))        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_shake_256f);
        }
    else        {
            throw new IllegalArgumentException("'privateKey' type not supported: " + privateKey.type.getName());
        }
    return signer
    }

}