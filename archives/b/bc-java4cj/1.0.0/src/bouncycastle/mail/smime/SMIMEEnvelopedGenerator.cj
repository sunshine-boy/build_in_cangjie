// SMIMEEnvelopedGenerator.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.SMIMEEnvelopedGenerator
// 模块: bouncycastle::mail::smime

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::cms::CMSEnvelopedDataGenerator
use bouncycastle::cms::CMSEnvelopedDataStreamGenerator
use bouncycastle::cms::CMSException
use bouncycastle::cms::RecipientInfoGenerator
use bouncycastle::operator::OutputEncryptor
use javax::activation::CommandMap
use javax::activation::MailcapCommandMap
use javax::mail::MessagingException
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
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

    public func addRecipientInfoGenerator(recipientInfoGen: RecipientInfoGenerator) {
    fact.addRecipientInfoGenerator(recipientInfoGen)
    }

    public func setBerEncodeRecipients(berEncodeRecipientSet: Bool) {
    fact.setBEREncodeRecipients(berEncodeRecipientSet)
    }

    public func getEncryptedContentType(): String {
    return ENVELOPED_DATA_CONTENT_TYPE
    }

    public func getContentEncryptor(content: MimeBodyPart, encryptor: OutputEncryptor): SMIMEStreamingProcessor {
    return ContentEncryptor(content, encryptor)
    }

    public func make(content: MimeBodyPart, encryptor: OutputEncryptor): MimeBodyPart {
    try        {
            MimeBodyPart data = new MimeBodyPart();

            data.setContent(getContentEncryptor(content, encryptor), getEncryptedContentType());
            data.addHeader("Content-Type", getEncryptedContentType());
            data.addHeader("Content-Disposition", "attachment; filename=\"smime.p7m\"");
            data.addHeader("Content-Description", "S/MIME Encrypted Message");
            data.addHeader("Content-Transfer-Encoding", encoding);

            return data;
        }
    catch (MessagingException e)        {
            throw new SMIMEException("exception putting multi-part together.", e);
        }
    }

    public func generate(content: MimeBodyPart, encryptor: OutputEncryptor): MimeBodyPart {
    return make(makeContentBodyPart(content), encryptor)
    }

    public func write(out: OutputStream) {
    var encrypted: OutputStream
    try            {
                if (_firstTime)
                {
                    encrypted = fact.open(out, _encryptor);

                    _firstTime = false;
                }
                else
                {
                    encrypted = fact.regenerate(out, _encryptor);
                }

                CommandMap commandMap = CommandMap.getDefaultCommandMap();

                if (commandMap instanceof MailcapCommandMap)
                {
                    _content.getDataHandler().setCommandMap(MailcapUtil.addCommands((MailcapCommandMap)commandMap));
                }

                _content.writeTo(encrypted);

                encrypted.close();
            }
    catch (MessagingException e)            {
                throw new WrappingIOException(e.toString(), e);
            }
    catch (CMSException e)            {
                throw new WrappingIOException(e.toString(), e);
            }
    }

    public func open(dataType: ASN1ObjectIdentifier, out: OutputStream, recipientInfos: ASN1EncodableVector, encryptor: OutputEncryptor): OutputStream {
    this.dataType = dataType
    this.recipientInfos = recipientInfos
    return super.open(dataType, out, recipientInfos, encryptor)
    }

    public func getCause(): Error {
    return cause
    }

}