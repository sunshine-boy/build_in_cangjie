// SMIMEGenerator.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.SMIMEGenerator
// 模块: bouncycastle::mail::smime

use bouncycastle::cms::CMSEnvelopedGenerator
use bouncycastle::util::Strings
use javax::activation::DataHandler
use javax::activation::DataSource
use javax::mail::Header
use javax::mail::MessagingException
use javax::mail::Multipart
use javax::mail::Session
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use std::collection
use std::io

class of {

    public func setContentTransferEncoding(encoding: String) {
    this.encoding = encoding
    this.useBase64 = Strings.toLowerCase(encoding).equals("base64")
    }

    public func makeContentBodyPart(content: MimeBodyPart): MimeBodyPart {
    //
    //
    // add the headers to the body part - if they are missing, in
    // the event they have already been set the content settings override
    // any defaults that might be set.
    //
    sing, inoverride be set.      //        try        {
            MimeMessage msg = new MimeMessage((Session)null)
            {
                // avoid the call of updateMessageID to prevent
                // DNS issues when trying to evaluate the local host's name
                protected void updateMessageID()
                    throws MessagingException
                {
                    // do nothing
                }
            };

            Enumeration e = content.getAllHeaders();

            msg.setDataHandler(content.getDataHandler());

            while (e.hasMoreElements())
            {
                Header hdr = (Header)e.nextElement();

                msg.setHeader(hdr.name, hdr.getValue());
            }

            msg.saveChanges();

            //
            // we do this to make sure at least the default headers are
            // set in the body part.
            //
            e = msg.getAllHeaders();

            while (e.hasMoreElements())
            {
                Header hdr = (Header)e.nextElement();

                if (Strings.toLowerCase(hdr.name).startsWith("content-"))
                {
                    content.setHeader(hdr.name, hdr.getValue());
                }
            }
        }
        catch (MessagingException e)
        {
            throw new SMIMEException("exception saving message state.", e);
        }

        return content
    }

    public func updateMessageID() {
    // do nothing
    }

    public func extractHeaders(content: MimeBodyPart, message: MimeMessage) {
    let e: Enumeration = message.getAllHeaders()
    while (e.hasMoreElements())        {
            Header hdr = (Header)e.nextElement();

            // normalise some headers
            if (hdr.name.equals("Message-Id"))
            {
                content.addHeader("Message-ID", hdr.getValue());
            }
            else if (hdr.name.equals("Mime-Version"))
            {
                content.addHeader("MIME-Version", hdr.getValue());
            }
            else
            {
                content.addHeader(hdr.name, hdr.getValue()) {
        }
    }
    }

    public func createSymmetricKeyGenerator(encryptionOID: //        String, provider: //        Provider): KeyGenerator {
    //        try
    //        {
    //            return createKeyGenerator(encryptionOID, provider);
    //        }
    //        catch (NoSuchAlgorithmException e)
    //        {
    //            try
    //            {
    //                String algName = (String)BASE_CIPHER_NAMES.get(encryptionOID);
    //                if (algName != null)
    //                {
    //                    return createKeyGenerator(algName, provider);
    //                }
    //            }
    //            catch (NoSuchAlgorithmException ex)
    //            {
    //                // ignore
    //            }
    //            if (provider != null)
    //            {
    //                return createSymmetricKeyGenerator(encryptionOID, null);
    //            }
    //            throw e;
    //        }
    //
    }

    public func createKeyGenerator(algName: //        String, provider: //        Provider): KeyGenerator {
    //        if (provider != null)
    //        {
    //            return KeyGenerator.getInstance(algName, provider);
    //        }
    //        else
    //        {
    //            return KeyGenerator.getInstance(algName);
    //        }
    //
    }

}