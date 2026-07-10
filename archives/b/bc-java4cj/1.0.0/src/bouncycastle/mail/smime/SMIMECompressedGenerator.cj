// SMIMECompressedGenerator.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.SMIMECompressedGenerator
// 模块: bouncycastle::mail::smime

use bouncycastle::cms::CMSCompressedDataGenerator
use bouncycastle::cms::CMSCompressedDataStreamGenerator
use bouncycastle::operator::OutputCompressor
use bouncycastle::util::Exceptions
use javax::activation::CommandMap
use javax::activation::MailcapCommandMap
use javax::mail::MessagingException
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use std::io
use std::security

class for {

    public func run(): Any {
    CommandMap.setDefaultCommandMap(mc)
    return null
    }

    public func make(content: MimeBodyPart, compressor: OutputCompressor): MimeBodyPart {
    try        {  
            MimeBodyPart data = new MimeBodyPart();
        
            data.setContent(new ContentCompressor(content, compressor), COMPRESSED_CONTENT_TYPE);
            data.addHeader("Content-Type", COMPRESSED_CONTENT_TYPE);
            data.addHeader("Content-Disposition", "attachment; filename=\"smime.p7z\"");
            data.addHeader("Content-Description", "S/MIME Compressed Message");
            data.addHeader("Content-Transfer-Encoding", encoding);

            return data;
        }
    catch (MessagingException e)        {
            throw new SMIMEException("exception putting multi-part together.", e);
        }
    }

    public func generate(content: MimeBodyPart, compressor: OutputCompressor): MimeBodyPart {
    return make(makeContentBodyPart(content), compressor)
    }

    public func write(out: OutputStream) {
    let cGen: CMSCompressedDataStreamGenerator = CMSCompressedDataStreamGenerator()
    let compressed: OutputStream = cGen.open(out, compressor)
    try            {
                content.writeTo(compressed);
                
                compressed.close();
            }
    catch (MessagingException e)            {
                throw Exceptions.ioException(e.toString(), e);
            }
    }

}