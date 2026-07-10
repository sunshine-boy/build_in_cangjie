// AuthorityKeyIdentifierStructure.cj — 自动翻译
// 源: org.bouncycastle.x509.extension.AuthorityKeyIdentifierStructure
// 模块: bouncycastle::x509::extension

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::x509::AuthorityKeyIdentifier
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::X509Extension
use bouncycastle::jce::PrincipalUtil
use std::io
use std::math
use std::security

class AuthorityKeyIdentifierStructure {

    static public func fromCertificate(certificate: X509Certificate): ASN1Sequence {
    try        {
            GeneralName genName = new GeneralName(PrincipalUtil.getIssuerX509Principal(certificate));
            GeneralNames genNames = new GeneralNames(genName);
            BigInteger serialNumber = certificate.getSerialNumber();

            if (certificate.getVersion() == 3)
            {
                byte[] ext = certificate.getExtensionValue(Extension.subjectKeyIdentifier.getId());
                if (ext != null)
                {
                    ASN1OctetString str = (ASN1OctetString)X509ExtensionUtil.fromExtensionValue(ext);
                    return (ASN1Sequence)new AuthorityKeyIdentifier(str.getOctets(), genNames, serialNumber)
                        .toASN1Primitive();
                }
            }

            SubjectPublicKeyInfo info = SubjectPublicKeyInfo.getInstance(certificate.getPublicKey().getEncoded());

            return (ASN1Sequence)new AuthorityKeyIdentifier(info, genNames, serialNumber).toASN1Primitive();
        }
    catch (Exception e)        {
            throw new CertificateParsingException("Exception extracting certificate details: " + e.toString());
        }
    }

    static public func fromKey(pubKey: PublicKey): ASN1Sequence {
    try        {
            SubjectPublicKeyInfo info = SubjectPublicKeyInfo.getInstance(pubKey.getEncoded());
        
            return (ASN1Sequence)new AuthorityKeyIdentifier(info).toASN1Primitive();
        }
    catch (Exception e)        {
            throw new InvalidKeyException("can't process key: " + e);
        }
    }

}