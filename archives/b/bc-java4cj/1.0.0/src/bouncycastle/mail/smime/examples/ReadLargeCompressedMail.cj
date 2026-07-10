// ReadLargeCompressedMail.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.examples.ReadLargeCompressedMail
// 模块: bouncycastle::mail::smime::examples

use bouncycastle::cms::jcajce::ZlibExpanderProvider
use bouncycastle::mail::smime::SMIMECompressedParser
use bouncycastle::mail::smime::SMIMEUtil
use bouncycastle::mail::smime::util::SharedFileInputStream
use javax::mail::Session
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use std::collection

class ReadLargeCompressedMail {

    static public func main(args[]: String) {
    //
    //
    // Get a Session object with the default properties.
    //
    perties.                Properties props = System.getProperties()
    let session: Session = Session.getDefaultInstance(props, null)
    let msg: MimeMessage = new MimeMessage(session, new SharedFileInputStream("compressed.message"))
    let m: SMIMECompressedParser = SMIMECompressedParser(msg)
    let res: MimeBodyPart = SMIMEUtil.toMimeBodyPart(m.getContent(new ZlibExpanderProvider()))
    ExampleUtils.dumpContent(res, args[0])
    }

}