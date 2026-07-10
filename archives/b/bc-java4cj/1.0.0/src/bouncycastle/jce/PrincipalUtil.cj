// PrincipalUtil.cj — 自动翻译
// 源: org.bouncycastle.jce.PrincipalUtil
// 模块: bouncycastle::jce

use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::x509::TBSCertList
use bouncycastle::asn1::x509::TBSCertificateStructure
use bouncycastle::asn1::x509::X509Name
use std::io
use std::security

class that {

    static public func getIssuerX509Principal(cert: X509Certificate): X509Principal {
    try        {
            TBSCertificateStructure tbsCert = TBSCertificateStructure.getInstance(
                    ASN1Primitive.fromByteArray(cert.getTBSCertificate()));

            return new X509Principal(X509Name.getInstance(tbsCert.getIssuer()));
        }
    catch (IOException e)        {
            throw new CertificateEncodingException(e.toString());
        }
    }

    static public func getSubjectX509Principal(cert: X509Certificate): X509Principal {
    try        {
            TBSCertificateStructure tbsCert = TBSCertificateStructure.getInstance(
                    ASN1Primitive.fromByteArray(cert.getTBSCertificate()));
            return new X509Principal(X509Name.getInstance(tbsCert.getSubject()));
        }
    catch (IOException e)        {
            throw new CertificateEncodingException(e.toString());
        }
    }

}