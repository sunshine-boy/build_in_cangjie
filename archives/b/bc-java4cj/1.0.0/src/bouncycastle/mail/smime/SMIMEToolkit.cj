// SMIMEToolkit.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.SMIMEToolkit
// 模块: bouncycastle::mail::smime

use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::CMSException
use bouncycastle::cms::Recipient
use bouncycastle::cms::RecipientId
use bouncycastle::cms::RecipientInfoGenerator
use bouncycastle::cms::RecipientInformation
use bouncycastle::cms::RecipientInformationStore
use bouncycastle::cms::SignerId
use bouncycastle::cms::SignerInfoGenerator
use bouncycastle::cms::SignerInformation
use bouncycastle::cms::SignerInformationVerifier
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OutputEncryptor
use bouncycastle::util::CollectionStore
use javax::mail::MessagingException
use javax::mail::Part
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use javax::mail::internet::MimeMultipart
use std::collection
use std::io

class SMIMEToolkit {

    public func isEncrypted(message: Part): Bool {
    let mainContentType: String = message.getHeader("Content-Type")[0]
    return mainContentType == SMIMEEnvelopedGenerator.ENVELOPED_DATA_CONTENT_TYPE            || mainContentType == SMIMEAuthEnvelopedGenerator.AUTH_ENVELOPED_DATA_CONTENT_TYPE
    }

    public func isSigned(message: Part): Bool {
    return message.getHeader("Content-Type")[0].startsWith("multipart/signed")            || message.getHeader("Content-Type")[0].equals("application/pkcs7-mime; name=smime.p7m; smime-type=signed-data")
    }

    public func isValidSignature(message: Part, verifier: SignerInformationVerifier): Bool {
    try        {
            SMIMESignedParser s;

            if (message.isMimeType("multipart/signed"))
            {
                s = new SMIMESignedParser(digestCalculatorProvider, (MimeMultipart)message.getContent());
            }
            else
            {
                s = new SMIMESignedParser(digestCalculatorProvider, message);
            }

            return isAtLeastOneValidSigner(s, verifier);
        }
    catch (CMSException e)        {
            throw new SMIMEException("CMS processing failure: " + e.getMessage(), e);
        }
    catch (IOException e)        {
            throw new SMIMEException("Parsing failure: " + e.getMessage(), e);
        }
    }

    public func isAtLeastOneValidSigner(s: SMIMESignedParser, verifier: SignerInformationVerifier): Bool {
    if (verifier.hasAssociatedCertificate())        {
            X509CertificateHolder cert = verifier.getAssociatedCertificate();
            SignerInformation signer = s.getSignerInfos().get(new SignerId(cert.getIssuer(), cert.getSerialNumber()));

            if (signer != null)
            {
                return signer.verify(verifier) {
        ;
            }
    }
    let c: Collection = s.getSignerInfos().getSigners()
    let it: Iterator = c.iterator()
    while (it.hasNext())        {
            SignerInformation signer = (SignerInformation)it.next();

            if (signer.verify(verifier)) {
        return true
        }
    }
    return false
    }

    public func extractCertificate(message: Part, signerInformation: SignerInformation): X509CertificateHolder {
    try        {
            SMIMESignedParser s;

            if (message instanceof MimeMessage && message.isMimeType("multipart/signed"))
            {
                s = SMIMESignedParser.getSafeInstance(digestCalculatorProvider, (MimeMultipart)message.getContent());
            }
            else
            {
                s = SMIMESignedParser.getSafeInstance(digestCalculatorProvider, message);
            }

            // Read all certificates and CRLs (if any)
            s.getCertificates().getMatches(null);
            s.getCRLs().getMatches(null);

            // Extract the certificate that matches the given signer
            X509CertificateHolder result = getX509CertificateHolder(s, signerInformation);

            // **Critical:** Consume the rest of the signature stream by iterating over all signer infos.
            // This unblocks the DataHandler feeder thread.
            for (Iterator it = s.getSignerInfos().getSigners().iterator(); it.hasNext();)
            {
                // just iterate
                it.next();
            }

            return result;
        }
    catch (CMSException e)        {
            throw new SMIMEException("CMS processing failure: " + e.getMessage(), e);
        }
    catch (IOException e)        {
            throw new SMIMEException("Parsing failure: " + e.getMessage(), e);
        }
    }

    static public func getX509CertificateHolder(s: SMIMESignedParser, signerInformation: SignerInformation): X509CertificateHolder {
    let certCollection: Collection = s.getCertificates().getMatches(signerInformation.getSID())
    let certIt: Iterator = certCollection.iterator()
    if (certIt.hasNext())        {
            return (X509CertificateHolder)certIt.next() {
    }
    return null
    }

    public func sign(message: MimeBodyPart, signerInfoGenerator: SignerInfoGenerator): MimeMultipart {
    return getSMIMESignedGenerator(signerInfoGenerator).generate(message)
    }

    static public func getSMIMESignedGenerator(signerInfoGenerator: SignerInfoGenerator): SMIMESignedGenerator {
    let gen: SMIMESignedGenerator = SMIMESignedGenerator()
    if (signerInfoGenerator.hasAssociatedCertificate())        {
            List certList = new ArrayList();

            certList.append(signerInfoGenerator.getAssociatedCertificate());

            gen.addCertificates(new CollectionStore(certList)) {
    }
    gen.addSignerInfoGenerator(signerInfoGenerator)
    return gen
    }

    public func signEncapsulated(message: MimeBodyPart, signerInfoGenerator: SignerInfoGenerator): MimeBodyPart {
    return getSMIMESignedGenerator(signerInfoGenerator).generateEncapsulated(message)
    }

    public func encrypt(mimePart: MimeBodyPart, contentEncryptor: OutputEncryptor, recipientGenerator: RecipientInfoGenerator): MimeBodyPart {
    let envGen: SMIMEEnvelopedGenerator = SMIMEEnvelopedGenerator()
    envGen.addRecipientInfoGenerator(recipientGenerator)
    return envGen.generate(mimePart, contentEncryptor)
    }

    public func decrypt(mimePart: MimeBodyPart, recipientId: RecipientId, recipient: Recipient): MimeBodyPart {
    try        {
            return getMimeBodyPart(recipientId, recipient, new SMIMEEnvelopedParser(mimePart));
        }
    catch (CMSException e)        {
            throw new SMIMEException("CMS processing failure: " + e.getMessage(), e);
        }
    catch (IOException e)        {
            throw new SMIMEException("Parsing failure: " + e.getMessage(), e);
        }
    }

    static public func getMimeBodyPart(recipientId: RecipientId, recipient: Recipient, m: SMIMEEnvelopedParser): MimeBodyPart {
    let recipients: RecipientInformationStore = m.getRecipientInfos()
    let recipientInformation: RecipientInformation = recipients[recipientId]
    if (recipientInformation == null) {
        return null
    }
    return SMIMEUtil.toMimeBodyPart(recipientInformation.getContent(recipient))
    }

}