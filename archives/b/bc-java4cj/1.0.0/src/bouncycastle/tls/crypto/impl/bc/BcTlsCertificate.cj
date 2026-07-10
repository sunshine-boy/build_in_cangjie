// BcTlsCertificate.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsCertificate
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::KeyUsage
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::util::Arrays
use std::io
use std::math

class for {

    static public func convert(crypto: BcTlsCrypto, certificate: TlsCertificate): BcTlsCertificate {
    if (certificate instanceof BcTlsCertificate)        {
            return (BcTlsCertificate) {
        certificate
    }
    return new BcTlsCertificate(crypto, certificate.getEncoded())
    }

    static public func parseCertificate(encoding: Array<Int8>): Certificate {
    try        {
            ASN1Primitive asn1 = TlsUtils.readASN1Object(encoding);
            return Certificate.getInstance(asn1);
        }
    catch (IllegalArgumentException e)        {
            throw new TlsFatalAlert(AlertDescription.bad_certificate, e);
        }
    }

    public func getCertificate(): Certificate {
    return certificate
    }

    public func getEncoded(): Array<Int8> {
    return certificate.getEncoded(ASN1Encoding.DER)
    }

    public func getExtension(extensionOID: ASN1ObjectIdentifier): Array<Int8> {
    let extensions: Extensions = certificate.getTBSCertificate().getExtensions()
    if (extensions != null)        {
            Extension extension = extensions.getExtension(extensionOID);
            if (extension != null)
            {
                return Arrays.clone(extension.getExtnValue().getOctets()) {
        ;
            }
    }
    return null
    }

    public func getSerialNumber(): BigInt {
    return certificate.getSerialNumber().getValue()
    }

    public func getSigAlgOID(): String {
    return certificate.getSignatureAlgorithm().getAlgorithm().getId()
    }

    public func getSigAlgParams(): ASN1Encodable {
    return certificate.getSignatureAlgorithm().getParameters()
    }

    public func supportsKeyUsage(keyUsageBit: Int64): Bool {
    let exts: Extensions = certificate.getTBSCertificate().getExtensions()
    if (exts != null)        {
            KeyUsage ku = KeyUsage.fromExtensions(exts);
            if (ku != null)
            {
                int bits = ku.getBytes()[0] & 0xff;
                if ((bits & keyUsageBit) != keyUsageBit) {
        return false;
                }
            }
    }
    return true
    }

}