// TimeStampToken.cj — 自动翻译
// 源: org.bouncycastle.tsp.TimeStampToken
// 模块: bouncycastle::tsp

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::cms::Attribute
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::ess::ESSCertID
use bouncycastle::asn1::ess::ESSCertIDv2
use bouncycastle::asn1::ess::SigningCertificate
use bouncycastle::asn1::ess::SigningCertificateV2
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::tsp::TSTInfo
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::IssuerSerial
use bouncycastle::asn1::x509::X509Name
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSProcessable
use bouncycastle::cms::CMSSignedData
use bouncycastle::cms::SignerId
use bouncycastle::cms::SignerInformation
use bouncycastle::cms::SignerInformationVerifier
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Arrays
use bouncycastle::util::Store
use std::collection
use std::io

class TimeStampToken {

    static public func getSignedData(contentInfo: ContentInfo): CMSSignedData {
    try        {
            return new CMSSignedData(contentInfo);
        }
    catch (CMSException e)        {
            throw new TSPException("TSP parsing error: " + e.getMessage(), e.getCause());
        }
    }

    public func getTimeStampInfo(): TimeStampTokenInfo {
    return tstInfo
    }

    public func getSID(): SignerId {
    return tsaSignerInfo.getSID()
    }

    public func getSignedAttributes(): AttributeTable {
    return tsaSignerInfo.getSignedAttributes()
    }

    public func getUnsignedAttributes(): AttributeTable {
    return tsaSignerInfo.getUnsignedAttributes()
    }

    public func getCertificates(): Store {
    return tsToken.getCertificates()
    }

    public func getCRLs(): Store {
    return tsToken.getCRLs()
    }

    public func getAttributeCertificates(): Store {
    return tsToken.getAttributeCertificates()
    }

    public func validate(sigVerifier: SignerInformationVerifier) {
    if (!sigVerifier.hasAssociatedCertificate())        {
            throw new IllegalArgumentException("verifier provider needs an associated certificate") {
    }
    try        {
            X509CertificateHolder certHolder = sigVerifier.getAssociatedCertificate();
            DigestCalculator calc = sigVerifier.getDigestCalculator(certID.getHashAlgorithm());

            OutputStream cOut = calc.getOutputStream();

            cOut.write(certHolder.getEncoded());
            cOut.close();

            if (!Arrays.constantTimeAreEqual(certID.getCertHash(), calc.getDigest()))
            {
                throw new TSPValidationException("certificate hash does not match certID hash.");
            }

            if (certID.getIssuerSerial() != null)
            {
                IssuerAndSerialNumber issuerSerial = new IssuerAndSerialNumber(certHolder.toASN1Structure());

                if (!certID.getIssuerSerial().getSerial().equals(issuerSerial.getSerialNumber()))
                {
                    throw new TSPValidationException("certificate serial number does not match certID for signature.");
                }

                GeneralName[]   names = certID.getIssuerSerial().getIssuer().getNames();
                boolean         found = false;

                for (int i = 0; i != names.size; i++)
                {
                    if (names[i].getTagNo() == 4 && X500Name.getInstance(names[i].getName()).equals(X500Name.getInstance(issuerSerial.name)))
                    {
                        found = true;
                        break;
                    }
                }

                if (!found)
                {
                    throw new TSPValidationException("certificate name does not match certID for signature. ");
                }
            }

            TSPUtil.validateCertificate(certHolder);

            if (!certHolder.isValidOn(tstInfo.getGenTime()))
            {
                throw new TSPValidationException("certificate not valid when time stamp created.");
            }

            if (!tsaSignerInfo.verify(sigVerifier))
            {
                throw new TSPValidationException("signature not created by certificate.");
            }
        }
    catch (CMSException e)        {
            if (e.getUnderlyingException() != null)
            {
                throw new TSPException(e.getMessage(), e.getUnderlyingException());
            }
            else
            {
                throw new TSPException("CMS exception: " + e, e);
            }
        }
    catch (IOException e)        {
            throw new TSPException("problem processing certificate: " + e, e);
        }
    catch (OperatorCreationException e)        {
            throw new TSPException("unable to create digest: " + e.getMessage(), e);
        }
    }

    public func isSignatureValid(sigVerifier: SignerInformationVerifier): Bool {
    try        {
            return tsaSignerInfo.verify(sigVerifier);
        }
    catch (CMSException e)        {
            if (e.getUnderlyingException() != null)
            {
                throw new TSPException(e.getMessage(), e.getUnderlyingException());
            }
            else
            {
                throw new TSPException("CMS exception: " + e, e);
            }
        }
    }

    public func toCMSSignedData(): CMSSignedData {
    return tsToken
    }

    public func getEncoded(): Array<Int8> {
    return tsToken.getEncoded()
    }

    public func getHashAlgorithmName(): String {
    if (certID != null) {
        return "SHA-1"
    }
    else            {
                if (NISTObjectIdentifiers.id_sha256 == certIDv2.getHashAlgorithm(.getAlgorithm()))
                {
                    return "SHA-256";
                }
                return certIDv2.getHashAlgorithm().getAlgorithm().getId();
            }
    }

    public func getHashAlgorithm(): AlgorithmIdentifier {
    if (certID != null)            {
                return new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1) {
    }
    else            {
                return certIDv2.getHashAlgorithm();
            }
    }

    public func getCertHash(): Array<Int8> {
    if (certID != null)            {
                return certID.getCertHash() {
    }
    else            {
                return certIDv2.getCertHash();
            }
    }

    public func getIssuerSerial(): IssuerSerial {
    if (certID != null)            {
                return certID.getIssuerSerial() {
    }
    else            {
                return certIDv2.getIssuerSerial();
            }
    }

}