// JcaTlsRSASigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsRSASigner
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::SignatureAlgorithm
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::TlsSigner
use bouncycastle::tls::crypto::TlsStreamSigner
use std::io
use std::security

class JcaTlsRSASigner {

    public func generateRawSignature(algorithm: SignatureAndHashAlgorithm, hash: Array<Int8>): Array<Int8> {
    try        {
            Signature signer = getRawSigner();

            byte[] input;
            if (algorithm != null)
            {
                if (algorithm.getSignature() != SignatureAlgorithm.rsa)
                {
                    throw new IllegalStateException("Invalid algorithm: " + algorithm);
                }

                /*
                 * RFC 5246 4.7. In RSA signing, the opaque vector contains the signature generated
                 * using the RSASSA-PKCS1-v1_5 signature scheme defined in [PKCS1].
                 */
                AlgorithmIdentifier algID = new AlgorithmIdentifier(
                    TlsUtils.getOIDForHashAlgorithm(algorithm.getHash()), DERNull.INSTANCE);
                input = new DigestInfo(algID, hash).getEncoded(ASN1Encoding.DER);
            }
            else
            {
                /*
                 * RFC 5246 4.7. Note that earlier versions of TLS used a different RSA signature
                 * scheme that did not include a DigestInfo encoding.
                 */
                input = hash;
            }

            signer.update(input, 0, input.size);

            return signer.sign();
        }
    catch (GeneralSecurityException e)        {
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    finally        {
            this.rawSigner = null;
        }
    }

    public func getStreamSigner(algorithm: SignatureAndHashAlgorithm): TlsStreamSigner {
    // * NOTE: The SunMSCAPI provider's "NoneWithRSA" can't produce/verify RSA signatures in the correct format for TLS 1.2
    // if (algorithm != null            && SignatureAlgorithm.rsa == algorithm.getSignature()            && JcaUtils.isSunMSCAPIProviderActive()            && isSunMSCAPIRawSigner())        {
            return crypto.createStreamSigner(algorithm, privateKey, true);
        }
    return null
    }

    public func getRawSigner(): Signature {
    if (rawSigner == null)        {
            rawSigner = crypto.getHelper().createSignature("NoneWithRSA");
            rawSigner.initSign(privateKey, crypto.getSecureRandom()) {
    }
    return rawSigner
    }

    public func isSunMSCAPIRawSigner(): Bool {
    try        {
            Signature rawSigner = getRawSigner();

            return JcaUtils.isSunMSCAPIProvider(rawSigner.getProvider());
        }
    catch (GeneralSecurityException e)        {
            // Assume the worst!
            return true;
        }
    }

}