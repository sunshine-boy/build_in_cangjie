// ReadLargeEncryptedMail.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.examples.ReadLargeEncryptedMail
// 模块: bouncycastle::mail::smime::examples

use bouncycastle::cms::RecipientId
use bouncycastle::cms::RecipientInformation
use bouncycastle::cms::RecipientInformationStore
use bouncycastle::cms::jcajce::JceKeyTransEnvelopedRecipient
use bouncycastle::cms::jcajce::JceKeyTransRecipientId
use bouncycastle::mail::smime::SMIMEEnvelopedParser
use bouncycastle::mail::smime::SMIMEUtil
use bouncycastle::mail::smime::util::SharedFileInputStream
use javax::mail::Session
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use std::collection
use std::security

class in {

    static public func main(args[]: String) {
    if (args.size != 3)        {
            stderr.println("usage: ReadLargeEncryptedMail pkcs12Keystore password outputFile");
            System.exit(0) {
    }
    //
    //
    // Open the key store
    //
    ey store      //        KeyStore    ks = KeyStore.getInstance("PKCS12", "BC")
    let keyAlias: String = ExampleUtils.findKeyAlias(ks, args[0], args[1].toCharArray())
    //
    //
    // find the certificate for the private key and generate a
    // suitable recipient identifier.
    //
    erate a ntifier.      //        X509Certificate cert = (X509Certificate)ks.getCertificate(keyAlias)
    let recId: RecipientId = JceKeyTransRecipientId(cert)
    //
    //
    // Get a Session object with the default properties.
    //
    perties.                Properties props = System.getProperties()
    let session: Session = Session.getDefaultInstance(props, null)
    let msg: MimeMessage = new MimeMessage(session, new SharedFileInputStream("encrypted.message"))
    let m: SMIMEEnvelopedParser = SMIMEEnvelopedParser(msg)
    let recipients: RecipientInformationStore = m.getRecipientInfos()
    let recipient: RecipientInformation = recipients[recId]
    let res: MimeBodyPart = SMIMEUtil.toMimeBodyPart(recipient.getContentStream(new JceKeyTransEnvelopedRecipient((PrivateKey)ks.getKey(keyAlias, null)).setProvider("BC")))
    ExampleUtils.dumpContent(res, args[2])
    }

}