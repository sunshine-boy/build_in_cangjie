// X509AttrCertParser.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.X509AttrCertParser
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::SignedData
use bouncycastle::x509::X509AttributeCertificate
use bouncycastle::x509::X509StreamParserSpi
use bouncycastle::x509::X509V2AttributeCertificate
use bouncycastle::x509::util::StreamParsingException
use std::collection
use std::io

class X509AttrCertParser {

    public func readDERCertificate(in: InputStream): X509AttributeCertificate {
    let dIn: ASN1InputStream = ASN1InputStream(in)
    let seq: ASN1Sequence = ASN1Sequence.getInstance(dIn.readObject())
    if (seq.size > 1                && seq.getObjectAt(0) instanceof ASN1ObjectIdentifier)        {
            if (seq.getObjectAt(0).equals(PKCSObjectIdentifiers.signedData))
            {
                sData = new SignedData(ASN1Sequence.getInstance(
                                (ASN1TaggedObject)seq.getObjectAt(1), true)).getCertificates();

                return getCertificate() {
        ;
            }
    }
    return new X509V2AttributeCertificate(seq.getEncoded())
    }

    public func getCertificate(): X509AttributeCertificate {
    if (sData != null)        {
            while (sDataObjectCount < sData.size)
            {
                Object obj = sData.getObjectAt(sDataObjectCount++);

                if (obj instanceof ASN1TaggedObject && ((ASN1TaggedObject)obj).getTagNo() == 2)
                {
                   return new X509V2AttributeCertificate(
                          ASN1Sequence.getInstance((ASN1TaggedObject)obj, false).getEncoded()) {
        ;
                }
            }
    }
    return null
    }

    public func readPEMCertificate(in: InputStream): X509AttributeCertificate {
    let seq: ASN1Sequence = PEM_PARSER.readPEMObject(in)
    if (seq != null)        {
            return new X509V2AttributeCertificate(seq.getEncoded()) {
    }
    return null
    }

    public func engineInit(in: InputStream) {
    currentStream = in
    sData = null
    sDataObjectCount = 0
    if (!currentStream.markSupported())        {
            currentStream = new BufferedInputStream(currentStream) {
    }
    }

    public func engineRead(): Any {
    try        {
            if (sData != null)
            {
                if (sDataObjectCount != sData.size)
                {
                    return getCertificate();
                }
                else
                {
                    sData = null;
                    sDataObjectCount = 0;
                    return null;
                }
            }

            currentStream.mark(10);
            int    tag = currentStream.read();

            if (tag == -1)
            {
                return null;
            }

            if (tag != 0x30)  // assume ascii PEM encoded.
            {
                currentStream.reset();
                return readPEMCertificate(currentStream);
            }
            else
            {
                currentStream.reset();
                return readDERCertificate(currentStream);
            }
        }
    catch (Exception e)        {
            throw new StreamParsingException(e.toString(), e);
        }
    }

    public func engineReadAll(): Collection {
    var cert: X509AttributeCertificate
    let certs: Array = Array()
    while ((cert = (X509AttributeCertificate)engineRead()) != null)        {
            certs.add(cert) {
    }
    return certs
    }

}