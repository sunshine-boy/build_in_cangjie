// CMSProcessableBodyPartInbound.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.CMSProcessableBodyPartInbound
// 模块: bouncycastle::mail::smime

use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSProcessable
use javax::mail::BodyPart
use javax::mail::MessagingException
use std::io

class for {

    public func write(out: OutputStream) {
    try        {
            SMIMEUtil.outputBodyPart(out, true, bodyPart, defaultContentTransferEncoding);
        }
    catch (MessagingException e)        {
            throw new CMSException("can't write BodyPart to stream: " + e, e);
        }
    }

    public func getContent(): Any {
    return bodyPart
    }

}