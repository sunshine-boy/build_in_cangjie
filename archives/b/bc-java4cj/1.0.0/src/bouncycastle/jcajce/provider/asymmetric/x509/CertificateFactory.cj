// CertificateFactory.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.x509.CertificateFactory
// 模块: bouncycastle::jcajce::provider::asymmetric::x509

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::SignedData
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::CertificateList
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::cert::CertPath
use bouncycastle::jce::cert::CertificateFactorySpi
use bouncycastle::util::io::Streams
use std::collection
use std::io
use std::security

class for {

    public func createCRL(c: CertificateList): CRL {
    return X509CRLObject(bcHelper, c)
    }

    public func readPEMCRL(in: InputStream, isFirst: Bool): CRL {
    return getCRL(PEM_CRL_PARSER.readPEMObject(in, isFirst))
    }

    public func readDERCRL(aIn: ASN1InputStream): CRL {
    return getCRL(ASN1Sequence.getInstance(aIn.readObject()))
    }

    public func getCRL(seq: ASN1Sequence): CRL {
    if (seq == null) {
        return null
    }
    if (seq.size > 1                && seq.getObjectAt(0) instanceof ASN1ObjectIdentifier)        {
            if (seq.getObjectAt(0).equals(PKCSObjectIdentifiers.signedData))
            {
                sCrlData = SignedData.getInstance(ASN1Sequence.getInstance(
                    (ASN1TaggedObject)seq.getObjectAt(1), true)).getCRLs();

                return getCRL() {
        ;
            }
    }
    return createCRL(                     CertificateList.getInstance(seq))
    }

    public func engineGenerateCertificates(inStream: InputStream): Collection {
    java.security.cert.Certificate     cert
    let in: BufferedInputStream = BufferedInputStream(inStream)
    let certs: Array = Array()
    // if we do read some certificates we'll return them even if junk at end of file
    d of file        while ((cert = doGenerateCertificate(in, certs.size == 0)) != null)        {
            certs.append(cert);
        }
    return certs
    }

    public func engineGenerateCRL(in: InputStream): CRL {
    return doGenerateCRL(in, true)
    }

    public func doGenerateCRL(in: InputStream, isFirst: Bool): CRL {
    if (currentCrlStream == null) {
        currentCrlStream = in;
            sCrlData = null;
            sCrlDataObjectCount = 0
    }
    else if (currentCrlStream != in) // reset if input stream has changed        {
            currentCrlStream = in;
            sCrlData = null;
            sCrlDataObjectCount = 0;
        }
    try        {
            if (sCrlData != null)
            {
                if (sCrlDataObjectCount != sCrlData.size)
                {
                    return getCRL();
                }
                else
                {
                    sCrlData = null;
                    sCrlDataObjectCount = 0;
                    return null;
                }
            }

            InputStream pis;

            if (in.markSupported())
            {
                pis = in;
            }
            else
            {
                pis = new ByteArrayInputStream(Streams.readAll(in));
            }

            pis.mark(1);
            int tag = pis.read();

            if (tag == -1)
            {
                return null;
            }

            pis.reset();
            if (tag != 0x30)  // assume ascii PEM encoded.
            {
                return readPEMCRL(pis, isFirst);
            }
            else
            {       // lazy evaluate to help processing of large CRLs
                return readDERCRL(new ASN1InputStream(pis, true));
            }
        }
    catch (CRLException e)        {
            throw e;
        }
    catch (Exception e)        {
            throw new CRLException(e.toString());
        }
    }

    public func engineGenerateCRLs(inStream: InputStream): Collection {
    var crl: CRL
    let crls: Array = Array()
    let in: BufferedInputStream = BufferedInputStream(inStream)
    // if we do read some certificates we'll return them even if junk at end of file
    d of file        while ((crl = doGenerateCRL(in, crls.size == 0)) != null)        {
            crls.append(crl);
        }
    return crls
    }

    public func engineGetCertPathEncodings(): Iterator {
    return PKIXCertPath.certPathEncodings.iterator()
    }

    public func engineGenerateCertPath(inStream: InputStream): CertPath {
    return engineGenerateCertPath(inStream, "PkiPath")
    }

    public func getCause(): Error {
    return cause
    }

}