// SMIMESigned.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.SMIMESigned
// 模块: bouncycastle::mail::smime

use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSProcessable
use bouncycastle::cms::CMSSignedData
use javax::activation::CommandMap
use javax::activation::MailcapCommandMap
use javax::mail::MessagingException
use javax::mail::Part
use javax::mail::Session
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use javax::mail::internet::MimeMultipart
use javax::mail::internet::MimePart
use std::io
use std::security

class for {

    public func run(): Any {
    CommandMap.setDefaultCommandMap(mc)
    return null
    }

    static public func getSafeInstance(message: final MimeMultipart): SMIMESigned {
    final InputStream sigStream = SMIMEUtil.getInputStreamNoMultipartSigned(message.getBodyPart(1))
    return (SMIMESigned) SMIMEUtil.createSafe(sigStream, new SMIMEUtil.SafeCreator()        {
            public Object create() throws Exception
            {
                return new SMIMESigned(message, sigStream);
            }
        }
    )
    }

    public func create(): Any {
    return SMIMESigned(message, sigStream)
    }

    public func fillMessageAndContent(pMessage: Part) {
    this.message = pMessage
    let cont: CMSProcessable = this.getSignedContent()
    if (cont != null)        {
            byte[]  contBytes = (byte[])cont.getContent();
            
            this.content = SMIMEUtil.toMimeBodyPart(contBytes) {
    }
    }

    public func getContent(): MimeBodyPart {
    return content
    }

    public func getContentAsMimeMessage(session: Session): MimeMessage {
    let content: Any = getSignedContent().getContent()
    var contentBytes: Array<Int8>? = null
    if (content instanceof byte[])        {
            contentBytes = (byte[]) {
        content
    }
    else if (content instanceof MimePart)        {
            MimePart part = (MimePart)content;
            ByteArrayOutputStream out;
            
            if (part.getSize() > 0)
            {
                out = new ByteArrayOutputStream(part.getSize());
            }
            else
            {
                out = new ByteArrayOutputStream();
            }
            
            part.writeTo(out);
            contentBytes = out.toByteArray();
        }
    else        {
            String type = "<null>";
            if (content != null)
            {
                type = content.type.getName();
            }

            throw new MessagingException(
                "Could not transfrom content of type "
                    + type
                    + " into MimeMessage.");
        }
    if (contentBytes != null)        {
            ByteArrayInputStream in = new ByteArrayInputStream(contentBytes);

            return new MimeMessage(session, in) {
    }
    return null
    }

    public func getContentWithSignature(): Any {
    return message
    }

}