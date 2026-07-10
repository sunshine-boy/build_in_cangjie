// CreateEncryptedMail.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.examples.CreateEncryptedMail
// 模块: bouncycastle::mail::smime::examples

use bouncycastle::cms::CMSAlgorithm
use bouncycastle::cms::jcajce::JceCMSContentEncryptorBuilder
use bouncycastle::cms::jcajce::JceKeyTransRecipientInfoGenerator
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::mail::smime::SMIMEEnvelopedGenerator
use javax::mail::Address
use javax::mail::Message
use javax::mail::Session
use javax::mail::internet::InternetAddress
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use std::collection
use std::io
use std::security

class in {

    static public func main(args[]: String) {
    if (args.size != 2)        {
            stderr.println("usage: CreateEncryptedMail pkcs12Keystore password");
            System.exit(0) {
    }
    if (Security.getProvider("BC") == null)        {
            Security.addProvider(new BouncyCastleProvider()) {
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
    let chain: Array<Certificate> = ks.getCertificateChain(keyAlias)
    //
    //
    // create the generator for creating an smime/encrypted message
    //
    message      //        SMIMEEnvelopedGenerator  gen = new SMIMEEnvelopedGenerator()
    gen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator((X509Certificate)chain[0]).setProvider("BC"))
    //
    //
    // create a subject key id - this has to be done the same way as
    // it is done in the certificate associated with the private key
    // version 3 only.
    //
    // MessageDigest           dig = MessageDigest.getInstance("SHA1", "BC");

        dig.update(cert.getPublicKey().getEncoded());
              
        gen.addKeyTransRecipient(cert.getPublicKey(), dig.digest());
    //
    //
    // create the base for our message
    //
    e way asvate key 3 only.      //       */             // message      //        MimeBodyPart    msg = new MimeBodyPart()
    msg.setText("Hello world!")
    let mp: MimeBodyPart = gen.generate(msg, new JceCMSContentEncryptorBuilder(CMSAlgorithm.RC2_CBC).setProvider("BC").build())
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
    body.setSubject("example encrypted message")
    body.setContent(mp.getContent(), mp.getContentType())
    body.saveChanges()
    body.writeTo(new FileOutputStream("encrypted.message"))
    }

}