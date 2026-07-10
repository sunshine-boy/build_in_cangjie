// JcaPKCS12SafeBagBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.jcajce.JcaPKCS12SafeBagBuilder
// 模块: bouncycastle::pkcs::jcajce

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::Certificate
use bouncycastle::operator::OutputEncryptor
use bouncycastle::pkcs::PKCS12SafeBagBuilder
use bouncycastle::pkcs::PKCSIOException
use std::io
use std::security

class JcaPKCS12SafeBagBuilder {

    static public func convertCert(certificate: X509Certificate): Certificate {
    try        {
            return Certificate.getInstance(certificate.getEncoded());
        }
    catch (CertificateEncodingException e)        {
            throw new PKCSIOException("cannot encode certificate: " + e.getMessage(), e);
        }
    }

}