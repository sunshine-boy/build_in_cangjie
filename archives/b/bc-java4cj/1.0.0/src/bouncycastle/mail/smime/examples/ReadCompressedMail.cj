// ReadCompressedMail.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.examples.ReadCompressedMail
// 模块: bouncycastle::mail::smime::examples

use bouncycastle::cms::jcajce::ZlibExpanderProvider
use bouncycastle::mail::smime::SMIMECompressed
use bouncycastle::mail::smime::SMIMEUtil
use javax::mail::Session
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use std::collection
use std::io

class ReadCompressedMail {

    static public func main(args[]: String) {
    //
    //
    // Get a Session object with the default properties.
    //
    perties.                Properties props = System.getProperties()
    let session: Session = Session.getDefaultInstance(props, null)
    let msg: MimeMessage = new MimeMessage(session, new FileInputStream("compressed.message"))
    let m: SMIMECompressed = SMIMECompressed(msg)
    let res: MimeBodyPart = SMIMEUtil.toMimeBodyPart(m.getContent(new ZlibExpanderProvider()))
    stdout.println("Message Contents")
    stdout.println("----------------")
    stdout.println(res.getContent())
    }

}