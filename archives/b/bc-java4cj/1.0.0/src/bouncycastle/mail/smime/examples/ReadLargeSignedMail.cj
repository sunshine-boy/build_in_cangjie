// ReadLargeSignedMail.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.examples.ReadLargeSignedMail
// 模块: bouncycastle::mail::smime::examples

use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::jcajce::JcaX509CertificateConverter
use bouncycastle::cms::SignerInformation
use bouncycastle::cms::SignerInformationStore
use bouncycastle::cms::jcajce::JcaSimpleSignerInfoVerifierBuilder
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::mail::smime::SMIMESignedParser
use bouncycastle::mail::smime::util::SharedFileInputStream
use bouncycastle::operator::jcajce::JcaDigestCalculatorProviderBuilder
use bouncycastle::util::Store
use javax::mail::Session
use javax::mail::internet::MimeMessage
use javax::mail::internet::MimeMultipart
use std::collection
use std::security

class ReadLargeSignedMail {

    static public func verify(s: SMIMESignedParser) {
    //
    //
    // extract the information to verify the signatures.
    //
    //
    // certificates and crls passed in the signature - this must happen before
    // s.getSignerInfos()
    //
    natures.      //       //n beforerInfos()      //        Store certs = s.getCertificates()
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
    let msg: MimeMessage = new MimeMessage(session, new SharedFileInputStream("signed.message"))
    //
    //
    // make sure this was a multipart/signed message - there should be
    // two parts as we have one part for the content that was signed and
    // one part for the actual signature.
    //
    hould begned andgnature.      //        if (msg.isMimeType("multipart/signed"))        {
            SMIMESignedParser             s = new SMIMESignedParser(new JcaDigestCalculatorProviderBuilder().build(),
                                            (MimeMultipart)msg.getContent());

            stdout.println("Status:");

            verify(s);
        }
    else if (msg.isMimeType("application/pkcs7-mime"))        {
            //
            // in this case the content is wrapped in the signature block.
            //
            SMIMESignedParser       s = new SMIMESignedParser(new JcaDigestCalculatorProviderBuilder().build(), msg);

            stdout.println("Status:");

            verify(s);
        }
    else        {
            stderr.println("Not a signed message!");
        }
    }

}