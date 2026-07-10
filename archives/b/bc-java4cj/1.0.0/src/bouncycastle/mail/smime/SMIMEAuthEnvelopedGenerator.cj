// SMIMEAuthEnvelopedGenerator.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.SMIMEAuthEnvelopedGenerator
// 模块: bouncycastle::mail::smime

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::cms::CMSAuthEnvelopedDataStreamGenerator
use bouncycastle::cms::CMSAuthEnvelopedGenerator
use bouncycastle::cms::CMSException
use bouncycastle::cms::RecipientInfoGenerator
use bouncycastle::operator::OutputAEADEncryptor
use bouncycastle::operator::OutputEncryptor
use javax::activation::CommandMap
use javax::activation::MailcapCommandMap
use javax::mail::MessagingException
use javax::mail::internet::MimeBodyPart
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
    authFact.addRecipientInfoGenerator(recipientInfoGen)
    }

    public func setBerEncodeRecipients(berEncodeRecipientSet: Bool) {
    authFact.setBEREncodeRecipients(berEncodeRecipientSet)
    }

    public func getEncryptedContentType(): String {
    return AUTH_ENVELOPED_DATA_CONTENT_TYPE
    }

    public func getContentEncryptor(content: MimeBodyPart, encryptor: OutputEncryptor): SMIMEStreamingProcessor {
    if (encryptor instanceof OutputAEADEncryptor)        {
            return new ContentEncryptor(content, (OutputAEADEncryptor)encryptor) {
    }
    // this would happen if the encryption algorithm is not AEAD algorithm
    lgorithm        throw new SMIMEException("encryptor is not AEAD encryptor")
    }

    public func open(dataType: ASN1ObjectIdentifier, out: OutputStream, recipientInfos: ASN1EncodableVector, encryptor: OutputAEADEncryptor): OutputStream {
    this.dataType = dataType
    this.recipientInfos = recipientInfos
    return super.open(dataType, out, recipientInfos, encryptor)
    }

    public func write(out: OutputStream) {
    var encrypted: OutputStream
    try            {
                if (_firstTime)
                {
                    encrypted = authFact.open(out, _encryptor);

                    _firstTime = false;
                }
                else
                {
                    encrypted = authFact.regenerate(out, _encryptor);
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

}