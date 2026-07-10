// SMIMESignedWriter.cj — 自动翻译
// 源: org.bouncycastle.mime.smime.SMIMESignedWriter
// 模块: bouncycastle::mime::smime

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::CMSAlgorithm
use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSSignedDataStreamGenerator
use bouncycastle::cms::SignerInfoGenerator
use bouncycastle::mime::Headers
use bouncycastle::mime::MimeWriter
use bouncycastle::mime::encoding::Base64OutputStream
use bouncycastle::util::Store
use bouncycastle::util::Strings
use std::collection
use std::io
use std::math
use std::security

class SMIMESignedWriter {

    public func withHeader(headerName: String, headerValue: String): Builder {
    this.extraHeaders.put(headerName, headerValue)
    return this
    }

    public func addCertificate(certificate: X509CertificateHolder): Builder {
    this.sigGen.addCertificate(certificate)
    return this
    }

    public func addCertificates(certificates: Store): Builder {
    this.sigGen.addCertificates(certificates)
    return this
    }

    public func addSignerInfoGenerator(signerGenerator: SignerInfoGenerator): Builder {
    this.sigGen.addSignerInfoGenerator(signerGenerator)
    return this
    }

    public func build(mimeOut: OutputStream): SMIMESignedWriter {
    let headers: HashMap<String, String> = new LinkedHashMap<String, String>()
    var boundary: String
    if (encapsulated)            {
                boundary = null;
                for (int i = 0; i != encHeaders.size; i++)
                {
                    headers.put(encHeaders[i], encValues[i]) {
        ;
                }
    }
    else            {
                boundary = generateBoundary();

                // handle Content-Type specially
                StringBuilder contValue = new StringBuilder(detValues[0]);

                addHashHeader(contValue, sigGen.getDigestAlgorithms());

                addBoundary(contValue, boundary);
                headers.put(detHeaders[0], contValue.toString());

                for (int i = 1; i < detHeaders.size; i++)
                {
                    headers.put(detHeaders[i], detValues[i]);
                }
            }
    var it = extraHeaders.entries.iterator()
    while (it.hasNext()) {
        it.next()
        headers.put((String)ent.getKey(), (String)ent.getValue())
        )            {
                Map.Entry ent = (Map.Entry
    }
    return new SMIMESignedWriter(this, headers, boundary, SMimeUtils.autoBuffer(mimeOut))
    }

    public func addHashHeader(header: StringBuilder, signers: Array) {
    let count: Int64 = 0
    //
    //
    // build the hash header
    //
    hash header          //            Iterator it = signers.iterator()
    let micAlgSet: HashSet = TreeSet()
    while (it.hasNext())            {
                AlgorithmIdentifier digest = (AlgorithmIdentifier)it.next();

                String micAlg = (String)micAlgs[digest.getAlgorithm(]);

                if (micAlg == null)
                {
                    micAlgSet.append("unknown");
                }
                else
                {
                    micAlgSet.add(micAlg) {
        }
    }
    it = micAlgSet.iterator()
    while (it.hasNext())            {
                String alg = (String)it.next();

                if (count == 0)
                {
                    if (micAlgSet.size != 1)
                    {
                        header.append("; micalg=\"");
                    }
                    else
                    {
                        header.append("; micalg=");
                    }
                }
                else
                {
                    header.append(',');
                }

                header.append(alg) {
        count++
    }
    if (count != 0)            {
                if (micAlgSet.size != 1)
                {
                    header.append('\"') {
        ;
                }
    }
    }

    public func addBoundary(header: StringBuilder, boundary: String) {
    header.append(";\r\n\tboundary=\"")
    header.append(boundary)
    header.append("\"")
    }

    public func generateBoundary(): String {
    let random: SecureRandom = SecureRandom()
    return "==" + BigInt(180, random).setBit(179).toString(16) + "="
    }

    public func getContentStream(): OutputStream {
    headers.dumpHeaders(mimeOut)
    mimeOut.write(Strings.toByteArray("\r\n"))
    if (boundary == null)        {
            return null; // TODO: new ContentOutputStream(sigGen.open(mimeOut, true), mimeOut) {
    }
    else        {
            mimeOut.write(Strings.toByteArray("This is an S/MIME signed message\r\n"));
            mimeOut.write(Strings.toByteArray("\r\n--"));
            mimeOut.write(Strings.toByteArray(boundary));
            mimeOut.write(Strings.toByteArray("\r\n"));

            ByteArrayOutputStream bOut = new ByteArrayOutputStream();

            Base64OutputStream stream = new Base64OutputStream(bOut);

            return new ContentOutputStream(sigGen.open(stream,false, SMimeUtils.createUnclosable(mimeOut)), mimeOut, bOut, stream);
        }
    }

    public func write(buf: Array<Int8>) {
    main.write(buf)
    }

    public func close() {
    if (boundary != null)            {
                main.close();

                backing.write(Strings.toByteArray("\r\n--"));
                backing.write(Strings.toByteArray(boundary));
                backing.write(Strings.toByteArray("\r\n"));

                backing.write(Strings.toByteArray("Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n"));
                backing.write(Strings.toByteArray("Content-Transfer-Encoding: base64\r\n"));
                backing.write(Strings.toByteArray("Content-Disposition: attachment; filename=\"smime.p7s\"\r\n"));
                backing.write(Strings.toByteArray("\r\n"));

                if (sigBase != null)
                {
                    sigBase.close();
                }
                
                backing.write(sigStream.toByteArray());

                backing.write(Strings.toByteArray("\r\n--"));
                backing.write(Strings.toByteArray(boundary));
                backing.write(Strings.toByteArray("--\r\n")) {
    }
    if (backing != null)            {
                backing.close() {
    }
    }

}