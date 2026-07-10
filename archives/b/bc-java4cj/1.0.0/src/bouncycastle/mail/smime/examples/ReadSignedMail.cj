// ReadSignedMail.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.examples.ReadSignedMail
// 模块: bouncycastle::mail::smime::examples

use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::jcajce::JcaX509CertificateConverter
use bouncycastle::cms::SignerInformation
use bouncycastle::cms::SignerInformationStore
use bouncycastle::cms::jcajce::JcaSimpleSignerInfoVerifierBuilder
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::mail::smime::SMIMESigned
use bouncycastle::util::Store
use javax::mail::BodyPart
use javax::mail::Multipart
use javax::mail::Session
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use javax::mail::internet::MimeMultipart
use std::collection
use std::io
use std::security

class ReadSignedMail {

    static public func verify(s: SMIMESigned) {
    //
    //
    // extract the information to verify the signatures.
    //
    //
    // certificates and crls passed in the signature
    //
    natures.      //       //ignature      //        Store certs = s.getCertificates()
    //
    //
    // SignerInfo blocks which contain the signatures
    //
    gnatures      //        SignerInformationStore  signers = s.getSignerInfos()
    let c: Collection = signers.getSigners()
    let it: Iterator = c.iterator()
    //
    //
    // check each signer
    //
    h signer      //        while (it.hasNext())        {
            SignerInformation   signer = (SignerInformation)it.next();
            Collection          certCollection = certs.getMatches(signer.getSID());

            Iterator        certIt = certCollection.iterator();
            X509Certificate cert = new JcaX509CertificateConverter().setProvider(BC).getCertificate((X509CertificateHolder)certIt.next());

            //
            // verify that the sig is correct and that it was generated
            // when the certificate was current
            //
            if (signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(cert)))
            {
                stdout.println("signature verified");
            }
            else
            {
                stdout.println("signature failed!");
            }
        }
    }

    static public func main(args: Array<String>) {
    //
    //
    // Get a Session object with the default properties.
    //
    perties.                Properties props = System.getProperties()
    let session: Session = Session.getDefaultInstance(props, null)
    let msg: MimeMessage = new MimeMessage(session, new FileInputStream("signed.message"))
    //
    //
    // make sure this was a multipart/signed message - there should be
    // two parts as we have one part for the content that was signed and
    // one part for the actual signature.
    //
    hould begned andgnature.      //        if (msg.isMimeType("multipart/signed"))        {
            SMIMESigned             s = new SMIMESigned(
                                            (MimeMultipart)msg.getContent());

            //
            // extract the content
            //
            MimeBodyPart            content = s.getContent();

            stdout.println("Content:");

            Object  cont = content.getContent();

            if (cont instanceof String)
            {
                stdout.println((String)cont);
            }
            else if (cont instanceof Multipart)
            {
                Multipart   mp = (Multipart)cont;
                int count = mp.getCount();
                for (int i = 0; i < count; i++)
                {
                    BodyPart    m = mp.getBodyPart(i);
                    Object      part = m.getContent();

                    stdout.println("Part " + i);
                    stdout.println("---------------------------");

                    if (part instanceof String)
                    {
                        stdout.println((String)part);
                    }
                    else
                    {
                        stdout.println("can't print...");
                    }
                }
            }

            stdout.println("Status:");

            verify(s);
        }
    else if (msg.isMimeType("application/pkcs7-mime")                || msg.isMimeType("application/x-pkcs7-mime"))        {
            //
            // in this case the content is wrapped in the signature block.
            //
            SMIMESigned             s = new SMIMESigned(msg);

            //
            // extract the content
            //
            MimeBodyPart            content = s.getContent();

            stdout.println("Content:");

            Object  cont = content.getContent();

            if (cont instanceof String)
            {
                stdout.println((String)cont);
            }

            stdout.println("Status:");

            verify(s);
        }
    else        {
            stderr.println("Not a signed message!");
        }
    }

}