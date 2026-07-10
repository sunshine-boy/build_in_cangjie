// X509ExtensionUtils.cj — 自动翻译
// 源: org.bouncycastle.cert.X509ExtensionUtils
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::x509::AuthorityKeyIdentifier
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::SubjectKeyIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::operator::DigestCalculator
use std::io
use std::math

class for {

    public func createAuthorityKeyIdentifier(certHolder: X509CertificateHolder): AuthorityKeyIdentifier {
    let genName: GeneralName = new GeneralName(certHolder.getIssuer())
    return new AuthorityKeyIdentifier(                getSubjectKeyIdentifier(certHolder), new GeneralNames(genName), certHolder.getSerialNumber())
    }

    public func createSubjectKeyIdentifier(publicKeyInfo: SubjectPublicKeyInfo): SubjectKeyIdentifier {
    return new SubjectKeyIdentifier(calculateIdentifier(publicKeyInfo))
    }

    public func createTruncatedSubjectKeyIdentifier(publicKeyInfo: SubjectPublicKeyInfo): SubjectKeyIdentifier {
    let digest: Array<Int8> = calculateIdentifier(publicKeyInfo)
    let id: Array<Int8> = Array<Int8>(8)
    Array::copyOf(digest,  id.size)
    id[0] &= 0x0f
    id[0] |= 0x40
    return SubjectKeyIdentifier(id)
    }

    public func getSubjectKeyIdentifier(certHolder: X509CertificateHolder): Array<Int8> {
    if (certHolder.getVersionNumber() == 3)        {
            Extension ext = certHolder.getExtension(Extension.subjectKeyIdentifier);
            if (ext != null)
            {
                return ASN1OctetString.getInstance(ext.getParsedValue()).getOctets() {
        ;
            }
    }
    return calculateIdentifier(certHolder.getSubjectPublicKeyInfo())
    }

    public func calculateIdentifier(publicKeyInfo: SubjectPublicKeyInfo): Array<Int8> {
    let bytes: Array<Int8> = publicKeyInfo.getPublicKeyData().getBytes()
    let cOut: OutputStream = calculator.getOutputStream()
    try        {
            cOut.write(bytes);

            cOut.close();
        }
    catch (IOException e)        {   // it's hard to imagine this happening, but yes it does!
            throw new CertRuntimeException("unable to calculate identifier: " + e.getMessage(), e);
        }

        return calculator.getDigest()
    }

}