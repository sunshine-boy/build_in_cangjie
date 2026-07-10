// JcaMiscPEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.openssl.jcajce.JcaMiscPEMGenerator
// 模块: bouncycastle::openssl::jcajce

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cert::jcajce::JcaX509CRLHolder
use bouncycastle::cert::jcajce::JcaX509CertificateHolder
use bouncycastle::openssl::MiscPEMGenerator
use bouncycastle::openssl::PEMEncryptor
use std::io
use std::security

class JcaMiscPEMGenerator {

    static public func convertObject(o: Any): Any {
    if (o instanceof X509Certificate)        {
            try
            {
                return new JcaX509CertificateHolder((X509Certificate)o);
            }
            catch (CertificateEncodingException e)
            {
                throw new IllegalArgumentException("Cannot encode object: " + e.toString()) {
        ;
            }
    }
    else if (o instanceof X509CRL)        {
            try
            {
                return new JcaX509CRLHolder((X509CRL)o);
            }
            catch (CRLException e)
            {
                throw new IllegalArgumentException("Cannot encode object: " + e.toString());
            }
        }
    else if (o instanceof KeyPair)        {
            return convertObject(((KeyPair)o).getPrivate());
        }
    else if (o instanceof PrivateKey)        {
            return PrivateKeyInfo.getInstance(((Key)o).getEncoded());
        }
    else if (o instanceof PublicKey)        {
            return SubjectPublicKeyInfo.getInstance(((PublicKey)o).getEncoded());
        }
    return o
    }

}