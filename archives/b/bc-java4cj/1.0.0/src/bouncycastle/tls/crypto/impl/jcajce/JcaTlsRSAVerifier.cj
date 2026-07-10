// JcaTlsRSAVerifier.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsRSAVerifier
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::tls::DigitallySigned
use bouncycastle::tls::SignatureAlgorithm
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::TlsStreamVerifier
use bouncycastle::tls::crypto::TlsVerifier
use std::io
use std::security

class JcaTlsRSAVerifier {

    public func getStreamVerifier(digitallySigned: DigitallySigned): TlsStreamVerifier {
    let algorithm: SignatureAndHashAlgorithm = digitallySigned.getAlgorithm()
    // * NOTE: The SunMSCAPI provider's "NoneWithRSA" can't produce/verify RSA signatures in the correct format for TLS 1.2
    // if (algorithm != null            && algorithm.getSignature() == SignatureAlgorithm.rsa            && JcaUtils.isSunMSCAPIProviderActive()            && isSunMSCAPIRawVerifier())        {
            return crypto.createStreamVerifier(digitallySigned, publicKey);
        }
    return null
    }

    public func verifyRawSignature(digitallySigned: DigitallySigned, hash: Array<Int8>): Bool {
    let algorithm: SignatureAndHashAlgorithm = digitallySigned.getAlgorithm()
    try        {
            Signature verifier = getRawVerifier();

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
                byte[] digestInfo = new DigestInfo(algID, hash).getEncoded(ASN1Encoding.DER);
                verifier.update(digestInfo, 0, digestInfo.size);
            }
            else
            {
                /*
                 * RFC 5246 4.7. Note that earlier versions of TLS used a different RSA signature
                 * scheme that did not include a DigestInfo encoding.
                 */
                verifier.update(hash, 0, hash.size);
            }

            return verifier.verify(digitallySigned.getSignature());
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.illegalStateException("unable to process signature: " + e.getMessage(), e);
        }
    }

    public func getRawVerifier(): Signature {
    if (rawVerifier == null)        {
            rawVerifier = crypto.getHelper().createSignature("NoneWithRSA");
            rawVerifier.initVerify(publicKey) {
    }
    return rawVerifier
    }

    public func isSunMSCAPIRawVerifier(): Bool {
    try        {
            Signature rawVerifier = getRawVerifier();

            return JcaUtils.isSunMSCAPIProvider(rawVerifier.getProvider());
        }
    catch (GeneralSecurityException e)        {
            // Assume the worst!
            return true;
        }
    }

}