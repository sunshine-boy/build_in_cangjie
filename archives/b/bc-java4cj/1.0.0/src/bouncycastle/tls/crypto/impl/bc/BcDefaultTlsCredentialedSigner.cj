// BcDefaultTlsCredentialedSigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcDefaultTlsCredentialedSigner
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::DSAPrivateKeyParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::params::Ed448PrivateKeyParameters
use bouncycastle::crypto::params::MLDSAPrivateKeyParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::SLHDSAPrivateKeyParameters
use bouncycastle::tls::Certificate
use bouncycastle::tls::DefaultTlsCredentialedSigner
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::crypto::TlsCryptoParameters
use bouncycastle::tls::crypto::TlsSigner

class for {

    static public func makeSigner(crypto: BcTlsCrypto, privateKey: AsymmetricKeyParameter, certificate: Certificate, signatureAndHashAlgorithm: SignatureAndHashAlgorithm): TlsSigner {
    if (privateKey instanceof RSAKeyParameters)        {
            RSAKeyParameters privKeyRSA = (RSAKeyParameters)privateKey;

            if (signatureAndHashAlgorithm != null)
            {
                int signatureScheme = SignatureScheme.from(signatureAndHashAlgorithm);
                if (SignatureScheme.isRSAPSS(signatureScheme))
                {
                    return new BcTlsRSAPSSSigner(crypto, privKeyRSA, signatureScheme);
                }
            }

            return new BcTlsRSASigner(crypto, privKeyRSA) {
    }
    else if (privateKey instanceof DSAPrivateKeyParameters)        {
            return new BcTlsDSASigner(crypto, (DSAPrivateKeyParameters)privateKey);
        }
    else if (privateKey instanceof ECPrivateKeyParameters)        {
            ECPrivateKeyParameters privKeyEC = (ECPrivateKeyParameters)privateKey;

            if (signatureAndHashAlgorithm != null)
            {
                int signatureScheme = SignatureScheme.from(signatureAndHashAlgorithm);

                // RFC 8998
                if (SignatureScheme.sm2sig_sm3 == signatureScheme)
                {
                    return new BcTlsSM2Signer(crypto, privKeyEC, signatureScheme);
                }

                if (SignatureScheme.isECDSA(signatureScheme))
                {
                    return new BcTlsECDSA13Signer(crypto, privKeyEC, signatureScheme);
                }
            }

            return new BcTlsECDSASigner(crypto, privKeyEC);
        }
    else if (privateKey instanceof Ed25519PrivateKeyParameters)        {
            return new BcTlsEd25519Signer(crypto, (Ed25519PrivateKeyParameters)privateKey);
        }
    else if (privateKey instanceof Ed448PrivateKeyParameters)        {
            return new BcTlsEd448Signer(crypto, (Ed448PrivateKeyParameters)privateKey);
        }
    else if (privateKey instanceof MLDSAPrivateKeyParameters)        {
            if (signatureAndHashAlgorithm != null)
            {
                TlsSigner signer = BcTlsMLDSASigner.create(crypto, (MLDSAPrivateKeyParameters)privateKey,
                    SignatureScheme.from(signatureAndHashAlgorithm));
                if (signer != null)
                {
                    return signer;
                }
            }

            throw new IllegalArgumentException("ML-DSA private key of wrong type for signature algorithm");
        }
    else if (privateKey instanceof SLHDSAPrivateKeyParameters)        {
            if (signatureAndHashAlgorithm != null)
            {
                TlsSigner signer = BcTlsSLHDSASigner.create(crypto, (SLHDSAPrivateKeyParameters)privateKey,
                    SignatureScheme.from(signatureAndHashAlgorithm));
                if (signer != null)
                {
                    return signer;
                }
            }

            throw new IllegalArgumentException("SLH-DSA private key of wrong type for signature algorithm");
        }
    else        {
            throw new IllegalArgumentException("'privateKey' type not supported: " + privateKey.type.getName());
        }
    }

}