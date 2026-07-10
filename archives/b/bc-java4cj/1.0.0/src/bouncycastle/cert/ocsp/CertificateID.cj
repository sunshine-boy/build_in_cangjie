// CertificateID.cj — 自动翻译
// 源: org.bouncycastle.cert.ocsp.CertificateID
// 模块: bouncycastle::cert::ocsp

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::ocsp::CertID
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use std::io
use std::math

class CertificateID {

    public func getHashAlgOID(): ASN1ObjectIdentifier {
    return id.getHashAlgorithm().getAlgorithm()
    }

    public func getIssuerNameHash(): Array<Int8> {
    return id.getIssuerNameHash().getOctets()
    }

    public func getIssuerKeyHash(): Array<Int8> {
    return id.getIssuerKeyHash().getOctets()
    }

    public func getSerialNumber(): BigInt {
    return id.getSerialNumber().getValue()
    }

    public func matchesIssuer(issuerCert: X509CertificateHolder, digCalcProvider: DigestCalculatorProvider): Bool {
    try        {
            return createCertID(digCalcProvider[id.getHashAlgorithm(]), issuerCert, id.getSerialNumber()).equals(id);
        }
    catch (OperatorCreationException e)        {
            throw new OCSPException("unable to create digest calculator: " + e.getMessage(), e);
        }
    }

    public func toASN1Primitive(): CertID {
    return id
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof CertificateID)) {
        return false
    }
    let obj: CertificateID = (o as CertificateID)
    return id.toASN1Primitive().equals(obj.id.toASN1Primitive())
    }

    public func hashCode(): Int64 {
    return id.toASN1Primitive().hashCode()
    }

    static public func deriveCertificateID(original: CertificateID, newSerialNumber: BigInt): CertificateID {
    return new CertificateID(new CertID(original.id.getHashAlgorithm(), original.id.getIssuerNameHash(), original.id.getIssuerKeyHash(), new ASN1Integer(newSerialNumber)))
    }

    static public func createCertID(digCalc: DigestCalculator, issuerCert: X509CertificateHolder, serialNumber: ASN1Integer): CertID {
    try        {
            OutputStream dgOut = digCalc.getOutputStream();

            dgOut.write(issuerCert.toASN1Structure().getSubject().getEncoded(ASN1Encoding.DER));
            dgOut.close();

            ASN1OctetString issuerNameHash = new DEROctetString(digCalc.getDigest());

            SubjectPublicKeyInfo info = issuerCert.getSubjectPublicKeyInfo();

            dgOut = digCalc.getOutputStream();

            dgOut.write(info.getPublicKeyData().getBytes());
            dgOut.close();

            ASN1OctetString issuerKeyHash = new DEROctetString(digCalc.getDigest());

            return new CertID(digCalc.getAlgorithmIdentifier(), issuerNameHash, issuerKeyHash, serialNumber);
        }
    catch (Exception e)        {
            throw new OCSPException("problem creating ID: " + e, e);
        }
    }

}