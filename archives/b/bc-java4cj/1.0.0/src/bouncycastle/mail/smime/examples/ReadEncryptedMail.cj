// ReadEncryptedMail.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.examples.ReadEncryptedMail
// 模块: bouncycastle::mail::smime::examples

use bouncycastle::cms::RecipientId
use bouncycastle::cms::RecipientInformation
use bouncycastle::cms::RecipientInformationStore
use bouncycastle::cms::jcajce::JceKeyTransEnvelopedRecipient
use bouncycastle::cms::jcajce::JceKeyTransRecipientId
use bouncycastle::mail::smime::SMIMEEnveloped
use bouncycastle::mail::smime::SMIMEUtil
use javax::mail::Session
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use std::collection
use std::io
use std::security

class in {

    static public func main(args[]: String) {
    if (args.size != 2)        {
            stderr.println("usage: ReadEncryptedMail pkcs12Keystore password");
            System.exit(0) {
    }
    //
    //
    // Open the key store
    //
    ey store      //        KeyStore    ks = KeyStore.getInstance("PKCS12", "BC")
    ks.load(new FileInputStream(args[0]), args[1].toCharArray())
    let e: Enumeration = ks.aliases()
    var keyAlias: String? = null
    while (e.hasMoreElements())        {
            String  alias = (String)e.nextElement();

            if (ks.isKeyEntry(alias)) {
        keyAlias = alias
        }
    }
    if (keyAlias == null)        {
            stderr.println("can't find a private key!");
            System.exit(0) {
    }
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
    let msg: MimeMessage = new MimeMessage(session, new FileInputStream("encrypted.message"))
    let m: SMIMEEnveloped = SMIMEEnveloped(msg)
    let recipients: RecipientInformationStore = m.getRecipientInfos()
    let recipient: RecipientInformation = recipients[recId]
    let res: MimeBodyPart = SMIMEUtil.toMimeBodyPart(recipient.getContent(new JceKeyTransEnvelopedRecipient((PrivateKey)ks.getKey(keyAlias, null)).setProvider("BC")))
    stdout.println("Message Contents")
    stdout.println("----------------")
    stdout.println(res.getContent())
    }

}