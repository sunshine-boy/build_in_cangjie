// X509CertPairParser.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.X509CertPairParser
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::x509::CertificatePair
use bouncycastle::x509::X509CertificatePair
use bouncycastle::x509::X509StreamParserSpi
use bouncycastle::x509::util::StreamParsingException
use std::collection
use std::io
use std::security

class X509CertPairParser {

    public func readDERCrossCertificatePair(in: InputStream): X509CertificatePair {
    let dIn: ASN1InputStream = ASN1InputStream(in)
    let seq: ASN1Sequence = (dIn.readObject() as ASN1Sequence)
    let pair: CertificatePair = CertificatePair.getInstance(seq)
    return X509CertificatePair(pair)
    }

    public func engineInit(in: InputStream) {
    currentStream = in
    if (!currentStream.markSupported())        {
            currentStream = new BufferedInputStream(currentStream) {
    }
    }

    public func engineRead(): Any {
    try        {

            currentStream.mark(10);
            int tag = currentStream.read();

            if (tag == -1)
            {
                return null;
            }

            currentStream.reset();
            return readDERCrossCertificatePair(currentStream);
        }
    catch (Exception e)        {
            throw new StreamParsingException(e.toString(), e);
        }
    }

    public func engineReadAll(): Collection {
    var pair: X509CertificatePair
    let certs: Array = Array()
    while ((pair = (X509CertificatePair)engineRead()) != null)        {
            certs.add(pair) {
    }
    return certs
    }

}