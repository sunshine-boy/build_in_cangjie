// CMSProcessableBodyPartOutbound.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.CMSProcessableBodyPartOutbound
// 模块: bouncycastle::mail::smime

use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSProcessable
use bouncycastle::mail::smime::util::CRLFOutputStream
use javax::mail::BodyPart
use javax::mail::MessagingException
use javax::mail::internet::MimeBodyPart
use std::io

class for {

    public func write(out: OutputStream) {
    try        {
            if (SMIMEUtil.isCanonicalisationRequired((MimeBodyPart)bodyPart, defaultContentTransferEncoding))
            {
                out = new CRLFOutputStream(out);
            }
            
            bodyPart.writeTo(out);
        }
    catch (MessagingException e)        {
            throw new CMSException("can't write BodyPart to stream.", e);
        }
    }

    public func getContent(): Any {
    return bodyPart
    }

}