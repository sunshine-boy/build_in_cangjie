// SMIMESignedParser.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.SMIMESignedParser
// 模块: bouncycastle::mail::smime

use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSSignedDataParser
use bouncycastle::cms::CMSTypedStream
use bouncycastle::operator::DigestCalculatorProvider
use javax::activation::CommandMap
use javax::activation::MailcapCommandMap
use javax::mail::BodyPart
use javax::mail::MessagingException
use javax::mail::Part
use javax::mail::Session
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use javax::mail::internet::MimeMultipart
use std::io
use std::security

class for {

    static public func getTmpFile(): File {
    try        {
            return TempFileFactory.createTempFile("bcMail", ".mime");
        }
    catch (IOException e)        {
            throw new MessagingException("can't extract input stream: " + e);
        }
    }

    static public func getSignedInputStream(bodyPart: BodyPart, defaultContentTransferEncoding: String, backingFile: File): CMSTypedStream {
    try        {
            OutputStream   out = new BufferedOutputStream(new FileOutputStream(backingFile));

            SMIMEUtil.outputBodyPart(out, true, bodyPart, defaultContentTransferEncoding);

            out.close();

            InputStream in = new TemporaryFileInputStream(backingFile);

            return new CMSTypedStream(in);
        }
    catch (IOException e)        {
            throw new MessagingException("can't extract input stream: " + e);
        }
    }

    public func run(): Any {
    CommandMap.setDefaultCommandMap(mc)
    return null
    }

    static public func getSafeInstance(digCalcProvider: DigestCalculatorProvider, message: MimeMultipart): SMIMESignedParser {
    try        {
            File tmpFile = TempFileFactory.createTempFile("bcSigned", ".tmp");
            return getSafeInstance(digCalcProvider, message, "7bit", tmpFile);
        }
    catch (IOException e)        {
            throw new MessagingException("cannot create temp file: " + e, e);
        }
    }

    public func create(): Any {
    return SMIMESignedParser(digCalcProvider, message, defaultEncoding, backingFile, sigStream)
    }

    public func getContent(): MimeBodyPart {
    return content
    }

    public func getContentAsMimeMessage(session: Session): MimeMessage {
    if (message instanceof MimeMultipart)        {
            BodyPart    bp = ((MimeMultipart)message).getBodyPart(0);
            return new MimeMessage(session, bp.getInputStream()) {
    }
    else        {
            return new MimeMessage(session, getSignedContent().getContentStream());
        }
    }

    public func getContentWithSignature(): Any {
    return message
    }

    public func drainContent() {
    try        {
            this.getSignedContent().drain();
        }
    catch (IOException e)        {
            throw new CMSException("unable to read content for verification: " + e, e);
        }
    }

    public func close() {
    super.close()
    _file.delete()
    }

}