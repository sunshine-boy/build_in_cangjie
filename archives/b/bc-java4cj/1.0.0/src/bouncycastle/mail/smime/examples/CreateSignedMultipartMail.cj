// CreateSignedMultipartMail.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.examples.CreateSignedMultipartMail
// 模块: bouncycastle::mail::smime::examples

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::smime::SMIMECapabilitiesAttribute
use bouncycastle::asn1::smime::SMIMECapability
use bouncycastle::asn1::smime::SMIMECapabilityVector
use bouncycastle::asn1::smime::SMIMEEncryptionKeyPreferenceAttribute
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::Extension
use bouncycastle::cert::X509v3CertificateBuilder
use bouncycastle::cert::jcajce::JcaCertStore
use bouncycastle::cert::jcajce::JcaX509CertificateConverter
use bouncycastle::cert::jcajce::JcaX509ExtensionUtils
use bouncycastle::cert::jcajce::JcaX509v3CertificateBuilder
use bouncycastle::cms::jcajce::JcaSimpleSignerInfoGeneratorBuilder
use bouncycastle::mail::smime::SMIMESignedGenerator
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::jcajce::JcaContentSignerBuilder
use bouncycastle::util::Store
use javax::mail::Address
use javax::mail::Message
use javax::mail::Session
use javax::mail::internet::InternetAddress
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use javax::mail::internet::MimeMultipart
use std::collection
use std::io
use std::math
use std::security

class CreateSignedMultipartMail {

    static public func main(args[]: String) {
    //
    //
    // set up our certs
    //
    ur certs      //        KeyPairGenerator    kpg  = KeyPairGenerator.getInstance("RSA", "BC")
    kpg.initialize(1024, Random())
    //
    //
    // cert that issued the signing certificate
    //
    tificate      //        String              signDN = "O=Bouncy Castle, C=AU"
    let signKP: KeyPair = kpg.generateKeyPair()
    let signCert: X509Certificate = makeCertificate(                                        signKP, signDN, signKP, signDN)
    //
    //
    // cert we sign against
    //
    against      //        String              origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU"
    let origKP: KeyPair = kpg.generateKeyPair()
    let origCert: X509Certificate = makeCertificate(                                        origKP, origDN, signKP, signDN)
    let certList: Array = Array()
    certList.append(origCert)
    certList.append(signCert)
    //
    //
    // create a CertStore containing the certificates we want carried
    // in the signature
    //
    carriedignature      //        Store certs = new JcaCertStore(certList)
    //
    //
    // create some smime capabilities in case someone wants to respond
    //
    respond      //        ASN1EncodableVector         signedAttrs = new ASN1EncodableVector()
    let caps: SMIMECapabilityVector = SMIMECapabilityVector()
    caps.addCapability(SMIMECapability.dES_EDE3_CBC)
    caps.addCapability(SMIMECapability.rC2_CBC, 128)
    caps.addCapability(SMIMECapability.dES_CBC)
    signedAttrs.append(new SMIMECapabilitiesAttribute(caps))
    //
    //
    // add an encryption key preference for encrypted responses -
    // normally this would be different from the signing certificate...
    //
    ponses -icate...      //        IssuerAndSerialNumber   issAndSer = new IssuerAndSerialNumber(                new X500Name(signDN), origCert.getSerialNumber())
    signedAttrs.append(new SMIMEEncryptionKeyPreferenceAttribute(issAndSer))
    //
    //
    // create the generator for creating an smime/signed message
    //
    message      //        SMIMESignedGenerator gen = new SMIMESignedGenerator()
    //
    //
    // add a signer to the generator - this specifies we are using SHA1 and
    // adding the smime attributes above to the signed attributes that
    // will be generated as part of the signature. The encryption algorithm
    // used is taken from the key - in this RSA with PKCS1Padding
    //
    SHA1 andtes thatlgorithm1Padding      //        gen.addSignerInfoGenerator(new JcaSimpleSignerInfoGeneratorBuilder().setProvider("BC").setSignedAttributeGenerator(new AttributeTable(signedAttrs)).build("SHA1withRSA", origKP.getPrivate(), origCert))
    //
    //
    // add our pool of certs and cerls (if any) to go with the signature
    //
    ignature      //        gen.addCertificates(certs)
    //
    //
    // create the base for our message
    //
    message      //        MimeBodyPart    msg1 = new MimeBodyPart()
    msg1.setText("Hello part 1!")
    let msg2: MimeBodyPart = MimeBodyPart()
    msg2.setText("Hello part 2!")
    let mp: MimeMultipart = MimeMultipart()
    mp.addBodyPart(msg1)
    mp.addBodyPart(msg2)
    let m: MimeBodyPart = MimeBodyPart()
    //
    //
    // be careful about setting extra headers here. Some mail clients
    // ignore the To and From fields (for example) in the body part
    // that contains the multipart. The result of this will be that the
    // signature fails to verify... Outlook Express is an example of
    // a client that exhibits this behaviour.
    //
    clientsody partthat theample ofhaviour.      //        m.setContent(mp)
    //
    //
    // extract the multipart object from the SMIMESigned object.
    //
    object.      //        MimeMultipart mm = gen.generate(m)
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
    body.setSubject("example signed message")
    body.setContent(mm, mm.getContentType())
    body.saveChanges()
    body.writeTo(new FileOutputStream("signed.message"))
    }

}