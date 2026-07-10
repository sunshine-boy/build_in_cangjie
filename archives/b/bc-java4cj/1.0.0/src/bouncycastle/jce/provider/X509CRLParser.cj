// X509CRLParser.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.X509CRLParser
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::SignedData
use bouncycastle::asn1::x509::CertificateList
use bouncycastle::x509::X509StreamParserSpi
use bouncycastle::x509::util::StreamParsingException
use std::collection
use std::io
use std::security

class X509CRLParser {

    public func readDERCRL(in: InputStream): CRL {
    let dIn: ASN1InputStream = ASN1InputStream(in)
    let seq: ASN1Sequence = (dIn.readObject() as ASN1Sequence)
    if (seq.size > 1                && seq.getObjectAt(0) instanceof ASN1ObjectIdentifier)        {
            if (seq.getObjectAt(0).equals(PKCSObjectIdentifiers.signedData))
            {
                sData = new SignedData(ASN1Sequence.getInstance(
                                (ASN1TaggedObject)seq.getObjectAt(1), true)).getCRLs();

                return getCRL() {
        ;
            }
    }
    return new X509CRLObject(CertificateList.getInstance(seq))
    }

    public func getCRL(): CRL {
    if (sData == null || sDataObjectCount >= sData.size) {
        return null
    }
    return new X509CRLObject(                        CertificateList.getInstance(                                sData.getObjectAt(sDataObjectCount++)))
    }

    public func readPEMCRL(in: InputStream): CRL {
    let seq: ASN1Sequence = PEM_PARSER.readPEMObject(in)
    if (seq != null)        {
            return new X509CRLObject(CertificateList.getInstance(seq)) {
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
                    return getCRL();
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
                return readPEMCRL(currentStream);
            }
            else
            {
                currentStream.reset();
                return readDERCRL(currentStream);
            }
        }
    catch (Exception e)        {
            throw new StreamParsingException(e.toString(), e);
        }
    }

    public func engineReadAll(): Collection {
    var crl: CRL
    let certs: Array = Array()
    while ((crl = (CRL)engineRead()) != null)        {
            certs.add(crl) {
    }
    return certs
    }

}