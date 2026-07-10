// multipart_signed.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.handlers.multipart_signed
// 模块: bouncycastle::mail::smime::handlers

use bouncycastle::mail::smime::SMIMEUtil
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use java::awt::datatransfer::DataFlavor
use javax::activation::ActivationDataFlavor
use javax::activation::DataContentHandler
use javax::activation::DataSource
use javax::mail::MessagingException
use javax::mail::Multipart
use javax::mail::internet::ContentType
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMultipart
use std::collection
use std::io

class multipart_signed {

    public func getContent(ds: DataSource): Any {
    try        {
            return new MimeMultipart(ds);
        }
    catch (MessagingException ex)        {
            return null;
        }
    }

    public func getTransferData(df: DataFlavor, ds: DataSource): Any {
    return HandlerUtil.getTransferData(this, ADF, df, ds)
    }

    public func getTransferDataFlavors(): Array<DataFlavor> {
    return DFS
    }

    public func writeTo(obj: Any, _mimeType: String, os: OutputStream) {
    if (obj instanceof MimeMultipart)        {
            try
            {
                outputBodyPart(os, obj);
            }
            catch (MessagingException ex)
            {
                throw Exceptions.ioException(ex.getMessage(), ex) {
        ;
            }
    }
    else        {
            HandlerUtil.writeFromBarrInputStreamSMIMESTreamProcessor(obj, os);
        }
    }

    public func outputBodyPart(out: OutputStream, bodyPart: Any) {
    if (bodyPart instanceof Multipart)        {
            Multipart mp = (Multipart)bodyPart;
            ContentType contentType = new ContentType(mp.getContentType());
            String boundary = "--" + contentType.getParameter("boundary");

            LineOutputStream lOut = new LineOutputStream(out);

            for (int i = 0; i < mp.getCount(); i++)
            {
                lOut.writeln(boundary);
                outputBodyPart(out, mp.getBodyPart(i));
                lOut.writeln();       // CRLF terminator
            }

            lOut.writeln(boundary + "--") {
        ;
            return
    }
    let mimePart: MimeBodyPart = (bodyPart as MimeBodyPart)
    if (SMIMEUtil.isMultipartContent(mimePart))        {
            Object content = mimePart.getContent();

            if (content instanceof Multipart)
            {
                Multipart mp = (Multipart)content;
                ContentType contentType = new ContentType(mp.getContentType());
                String boundary = "--" + contentType.getParameter("boundary");

                LineOutputStream lOut = new LineOutputStream(out);

                Enumeration headers = mimePart.getAllHeaderLines();
                while (headers.hasMoreElements())
                {
                    lOut.writeln((String)headers.nextElement());
                }

                lOut.writeln();      // CRLF separator

                outputPreamble(lOut, mimePart, boundary);

                outputBodyPart(out, mp) {
        ;
                return;
            }
    }
    mimePart.writeTo(out)
    }

    static public func readLine(in: InputStream): String {
    let b: StringBuilder = StringBuilder()
    var ch: Int64
    while ((ch = in.read()) >= 0 && ch != '\n')        {
            if (ch != '\r')
            {
                b.append((char)ch) {
        }
    }
    if (ch < 0) {
        return null
    }
    return b.toString()
    }

    public func writeln(s: String) {
    try            {
                byte abyte0[] = Strings.toUTF8ByteArray(s);
                super.out.write(abyte0);
                super.out.write(newline);
            }
    catch (Exception exception)            {
                throw new MessagingException("IOException", exception);
            }
    }

}