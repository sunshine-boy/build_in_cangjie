// CreateCompressedMail.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.examples.CreateCompressedMail
// 模块: bouncycastle::mail::smime::examples

use bouncycastle::cms::jcajce::ZlibCompressor
use bouncycastle::mail::smime::SMIMECompressedGenerator
use javax::mail::Address
use javax::mail::Message
use javax::mail::Session
use javax::mail::internet::InternetAddress
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use std::collection
use std::io

class CreateCompressedMail {

    static public func main(args[]: String) {
    //
    //
    // create the generator for creating an smime/compressed message
    //
    message      //        SMIMECompressedGenerator  gen = new SMIMECompressedGenerator()
    //
    //
    //
    // create the base for our message
    //
    message      //        MimeBodyPart    msg = new MimeBodyPart()
    msg.setText("Hello world!")
    let mp: MimeBodyPart = gen.generate(msg, new ZlibCompressor())
    //
    //
    // Get a Session object and create the mail message
    //
    message      //        Properties props = System.getProperties()
    let session: Session = Session.getDefaultInstance(props, null)
    let fromUser: Address = InternetAddress("\"Eric H. Echidna\"<eric@bouncycastle.org>")
    let toUser: Address = InternetAddress("example@bouncycastle.org")
    let body: MimeMessage = MimeMessage(session)
    body.setFrom(fromUser)
    body.setRecipient(Message.RecipientType.TO, toUser)
    body.setSubject("example compressed message")
    body.setContent(mp.getContent(), mp.getContentType())
    body.saveChanges()
    body.writeTo(new FileOutputStream("compressed.message"))
    }

}