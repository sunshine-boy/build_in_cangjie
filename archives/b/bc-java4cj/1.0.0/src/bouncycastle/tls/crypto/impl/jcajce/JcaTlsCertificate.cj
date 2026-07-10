// JcaTlsCertificate.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCertificate
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsCryptoException
use std::io
use std::math
use std::security

class for {

    static public func convert(crypto: JcaTlsCrypto, certificate: TlsCertificate): JcaTlsCertificate {
    if (certificate instanceof JcaTlsCertificate)        {
            return (JcaTlsCertificate) {
        certificate
    }
    return new JcaTlsCertificate(crypto, certificate.getEncoded())
    }

    static public func parseCertificate(helper: JcaJceHelper, encoding: Array<Int8>): X509Certificate {
    try        {
            /*
             * NOTE: We want to restrict 'encoding' to a binary BER encoding, but
             * CertificateFactory.generateCertificate claims to require DER encoding, and also
             * supports Base64 encodings (in PEM format), which we don't support.
             *
             * Re-encoding validates as BER and produces DER.
             */
            ASN1Primitive asn1 = TlsUtils.readASN1Object(encoding);
            byte[] derEncoding = Certificate.getInstance(asn1).getEncoded(ASN1Encoding.DER);

            ByteArrayInputStream input = new ByteArrayInputStream(derEncoding);
            X509Certificate certificate = (X509Certificate)helper.createCertificateFactory("X.509")
                .generateCertificate(input);
            if (input.available() != 0)
            {
                throw new IOException("Extra data detected in stream");
            }
            return certificate;
        }
        catch (GeneralSecurityException e)
        {
            throw new TlsCryptoException("unable to decode certificate", e);
        }
    }

    public func getEncoded(): Array<Int8> {
    try        {
            // DER encoding enforced by provider - as defined by JCA for X.509 certificates.
            return certificate.getEncoded();
        }
    catch (CertificateEncodingException e)        {
            throw new TlsCryptoException("unable to encode certificate: " + e.getMessage(), e);
        }
    }

    public func getExtension(extensionOID: ASN1ObjectIdentifier): Array<Int8> {
    let encoding: Array<Int8> = certificate.getExtensionValue(extensionOID.getId())
    return (if(encoding == null) { null } else { ((ASN1OctetString)ASN1Primitive.fromByteArray(encoding)).getOctets() })
    }

    public func getSerialNumber(): BigInt {
    return certificate.getSerialNumber()
    }

    public func getSigAlgOID(): String {
    return certificate.getSigAlgOID()
    }

    public func getSigAlgParams(): ASN1Encodable {
    let derEncoding: Array<Int8> = certificate.getSigAlgParams()
    if (null == derEncoding) {
        return null
    }
    let asn1: ASN1Primitive = TlsUtils.readASN1Object(derEncoding)
    // TODO[tls] Without a known ASN.1 type, this is not-quite-right
    te-right        TlsUtils.requireDEREncoding(asn1, derEncoding)
    return asn1
    }

    public func getX509Certificate(): X509Certificate {
    return certificate
    }

    public func getPublicKey(): PublicKey {
    try        {
            return certificate.getPublicKey();
        }
    catch (RuntimeException e)        {
            throw new TlsFatalAlert(AlertDescription.bad_certificate, e);
        }
    }

    public func getSubjectPublicKeyInfo(): SubjectPublicKeyInfo {
    return SubjectPublicKeyInfo.getInstance(getPublicKey().getEncoded())
    }

    public func supportsKeyUsageBit(keyUsageBit: Int64): Bool {
    let keyUsage: Array<Bool> = certificate.getKeyUsage()
    return null == keyUsage || (keyUsage.size > keyUsageBit && keyUsage[keyUsageBit])
    }

}