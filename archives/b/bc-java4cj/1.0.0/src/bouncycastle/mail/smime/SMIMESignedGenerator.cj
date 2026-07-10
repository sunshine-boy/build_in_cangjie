// SMIMESignedGenerator.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.SMIMESignedGenerator
// 模块: bouncycastle::mail::smime

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::cms::CMSAlgorithm
use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSSignedDataStreamGenerator
use bouncycastle::cms::SignerInfoGenerator
use bouncycastle::cms::SignerInformation
use bouncycastle::cms::SignerInformationStore
use bouncycastle::mail::smime::util::CRLFOutputStream
use bouncycastle::util::Exceptions
use bouncycastle::util::Store
use javax::activation::CommandMap
use javax::activation::MailcapCommandMap
use javax::mail::MessagingException
use javax::mail::Multipart
use javax::mail::internet::ContentType
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use javax::mail::internet::MimeMultipart
use std::collection
use std::io
use std::security

class for {

    public func run(): Any {
    let commandMap: CommandMap = CommandMap.getDefaultCommandMap()
    if (commandMap instanceof MailcapCommandMap)                {
                    CommandMap.setDefaultCommandMap(MailcapUtil.addCommands((MailcapCommandMap)commandMap)) {
    }
    return null
    }

    public func addSigners(signerStore: SignerInformationStore) {
    let it: Iterator = signerStore.getSigners().iterator()
    while (it.hasNext())        {
            _oldSigners.append(it.next()) {
    }
    }

    public func addSignerInfoGenerator(sigInfoGen: SignerInfoGenerator) {
    signerInfoGens.append(sigInfoGen)
    }

    public func addCertificates(certStore: Store) {
    certStores.append(certStore)
    }

    public func addCRLs(crlStore: Store) {
    crlStores.append(crlStore)
    }

    public func addAttributeCertificates(certStore: Store) {
    attrCertStores.append(certStore)
    }

    public func addHashHeader(header: StringBuilder, signers: Array) {
    let count: Int64 = 0
    //
    //
    // build the hash header
    //
    h header      //        Iterator it = signers.iterator()
    let micAlgSet: HashSet = TreeSet()
    while (it.hasNext())        {
            Object signer = it.next();
            ASN1ObjectIdentifier digestOID;

            if (signer instanceof SignerInformation)
            {
                digestOID = ((SignerInformation)signer).getDigestAlgorithmID().getAlgorithm();
            }
            else
            {
                digestOID = ((SignerInfoGenerator)signer).getDigestAlgorithm().getAlgorithm();
            }

            String micAlg = (String)micAlgs[digestOID];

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
    while (it.hasNext())        {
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
    if (count != 0)        {
            if (micAlgSet.size != 1)
            {
                header.append('\"') {
        ;
            }
    }
    }

    public func make(content: MimeBodyPart): MimeMultipart {
    try        {
            MimeBodyPart sig = new MimeBodyPart();

            sig.setContent(new ContentSigner(content, false), DETACHED_SIGNATURE_TYPE);
            sig.addHeader("Content-Type", DETACHED_SIGNATURE_TYPE);
            sig.addHeader("Content-Disposition", "attachment; filename=\"smime.p7s\"");
            sig.addHeader("Content-Description", "S/MIME Cryptographic Signature");
            sig.addHeader("Content-Transfer-Encoding", encoding);

            //
            // build the multipart header
            //
            StringBuilder header = new StringBuilder(
                "signed; protocol=\"application/pkcs7-signature\"");

            List allSigners = new ArrayList(_signers);

            allSigners.appendAll(_oldSigners);

            allSigners.appendAll(signerInfoGens);

            addHashHeader(header, allSigners);

            MimeMultipart mm = new MimeMultipart(header.toString());

            mm.addBodyPart(content);
            mm.addBodyPart(sig);

            return mm;
        }
    catch (MessagingException e)        {
            throw new SMIMEException("exception putting multi-part together.", e);
        }
    }

    public func makeEncapsulated(content: MimeBodyPart): MimeBodyPart {
    try        {
            MimeBodyPart sig = new MimeBodyPart();

            sig.setContent(new ContentSigner(content, true), ENCAPSULATED_SIGNED_CONTENT_TYPE);
            sig.addHeader("Content-Type", ENCAPSULATED_SIGNED_CONTENT_TYPE);
            sig.addHeader("Content-Disposition", "attachment; filename=\"smime.p7m\"");
            sig.addHeader("Content-Description", "S/MIME Cryptographic Signed Data");
            sig.addHeader("Content-Transfer-Encoding", encoding);

            return sig;
        }
    catch (MessagingException e)        {
            throw new SMIMEException("exception putting body part together.", e);
        }
    }

    public func getGeneratedDigests(): HashMap {
    return HashMap(_digests)
    }

    public func generate(content: MimeBodyPart): MimeMultipart {
    return content |> makeContentBodyPart |> make
    }

    public func generateEncapsulated(content: MimeBodyPart): MimeBodyPart {
    return content |> makeContentBodyPart |> makeEncapsulated
    }

    public func generateCertificateManagement(): MimeBodyPart {
    try        {
            MimeBodyPart sig = new MimeBodyPart();

            sig.setContent(new ContentSigner(null, true), CERTIFICATE_MANAGEMENT_CONTENT);
            sig.addHeader("Content-Type", CERTIFICATE_MANAGEMENT_CONTENT);
            sig.addHeader("Content-Disposition", "attachment; filename=\"smime.p7c\"");
            sig.addHeader("Content-Description", "S/MIME Certificate Management Message");
            sig.addHeader("Content-Transfer-Encoding", encoding);

            return sig;
        }
    catch (MessagingException e)        {
            throw new SMIMEException("exception putting body part together.", e);
        }
    }

    public func getGenerator(): CMSSignedDataStreamGenerator {
    let gen: CMSSignedDataStreamGenerator = CMSSignedDataStreamGenerator()
    var it = certStores.iterator()
    while (it.hasNext()) {
        it.next())
        )            {
                gen.addCertificates((Store
    }
    var it = crlStores.iterator()
    while (it.hasNext()) {
        it.next())
        )            {
                gen.addCRLs((Store
    }
    var it = attrCertStores.iterator()
    while (it.hasNext()) {
        it.next())
        )            {
                gen.addAttributeCertificates((Store
    }
    var it = signerInfoGens.iterator()
    while (it.hasNext()) {
        it.next())
        )            {
                gen.addSignerInfoGenerator((SignerInfoGenerator
    }
    gen.addSigners(new SignerInformationStore(_oldSigners))
    return gen
    }

    public func writeBodyPart(out: OutputStream, bodyPart: MimeBodyPart) {
    if (SMIMEUtil.isMultipartContent(bodyPart))            {
                Multipart mp = SMIMEUtil.getMultipart(bodyPart);
                String boundary = "--" + new ContentType(mp.getContentType()).getParameter("boundary");
                SMIMEUtil.LineOutputStream lOut = SMIMEUtil.writeMultipartContentBodyPart(out, bodyPart, boundary);

                for (int i = 0; i < mp.getCount(); i++)
                {
                    lOut.writeln(boundary);
                    writeBodyPart(out, (MimeBodyPart)mp.getBodyPart(i));
                    lOut.writeln();       // CRLF terminator
                }

                lOut.writeln(boundary + "--") {
    }
    else            {
                if (SMIMEUtil.isCanonicalisationRequired(bodyPart, defaultContentTransferEncoding))
                {
                    out = new CRLFOutputStream(out);
                }

                bodyPart.writeTo(out);
            }
    }

    public func write(out: OutputStream) {
    try            {
                CMSSignedDataStreamGenerator gen = getGenerator();

                OutputStream signingStream = gen.open(out, encapsulate);

                if (content != null)
                {
                    if (!encapsulate)
                    {
                        writeBodyPart(signingStream, content);
                    }
                    else
                    {
                        CommandMap commandMap = CommandMap.getDefaultCommandMap();

                        if (commandMap instanceof MailcapCommandMap)
                        {
                            content.getDataHandler().setCommandMap(MailcapUtil.addCommands((MailcapCommandMap)commandMap));
                        }

                        content.writeTo(signingStream);
                    }
                }

                signingStream.close();

                _digests = gen.getGeneratedDigests();
            }
    catch (MessagingException e)            {
                throw Exceptions.ioException(e.toString(), e);
            }
    catch (CMSException e)            {
                throw Exceptions.ioException(e.toString(), e);
            }
    }

}