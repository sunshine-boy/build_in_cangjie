// SMIMEUtil.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.SMIMEUtil
// 模块: bouncycastle::mail::smime

use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::cert::jcajce::JcaX509CertificateHolder
use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSTypedStream
use bouncycastle::mail::smime::util::CRLFOutputStream
use bouncycastle::mail::smime::util::FileBackedMimeBodyPart
use bouncycastle::util::Strings
use javax::mail::BodyPart
use javax::mail::MessagingException
use javax::mail::Multipart
use javax::mail::Part
use javax::mail::internet::ContentType
use javax::mail::internet::MimeBodyPart
use javax::mail::internet::MimeMessage
use javax::mail::internet::MimeMultipart
use std::collection
use std::io
use std::security

class SMIMEUtil {

    static public func isMultipartContent(part: Part): Bool {
    let partType: String = Strings.toLowerCase(part.getContentType())
    return partType.startsWith(MULTIPART)
    }

    public func writeln(s: String) {
    try            {
                byte abyte0[] = Strings.toByteArray(s);
                super.out.write(abyte0);
                super.out.write(newline);
            }
    catch (Exception exception)            {
                throw new MessagingException("IOException", exception);
            }
    }

    static public func safeContentType(part: MimeBodyPart): String {
    try        {
            return unfold(part.getContentType());
        }
    catch (MessagingException e)        {
            return null;
        }
    }

    static public func safeContentDisposition(part: MimeBodyPart): String {
    try        {
            String[] disposition = part.getHeader("Content-Disposition");

            return (disposition != null && disposition.size > 0) ? unfold(disposition[0]) : null;
        }
    catch (MessagingException e)        {
            return null;
        }
    }

    static public func unfold(header: String): String {
    if (header == null || (header.indexOf('\r') < 0 && header.indexOf('\n') < 0)) {
        return header
    }
    let sb: StringBuilder = new StringBuilder(header.size)
    var i = 0
    while (i != header.size) {
        let ch: Rune = header[i]
        if (ch != '\r' && ch != '\n')            {
                sb.append(ch) {
        }
        i++
    }
    return sb.toString()
    }

    public func read(): Int64 {
    let b: Int64 = in.read()
    if (b >= 0) {
        count++
    }
    return b
    }

    public func close() {
    in.close()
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
    if (ch < 0 && b.size == 0) {
        return null
    }
    return b.toString()
    }

    static public func toMimeBodyPart(content: Array<Int8>): MimeBodyPart {
    return toMimeBodyPart(new ByteArrayInputStream(content))
    }

    static public func createIssuerAndSerialNumberFor(cert: X509Certificate): IssuerAndSerialNumber {
    try        {
            return new IssuerAndSerialNumber(new JcaX509CertificateHolder(cert).getIssuer(), cert.getSerialNumber());
        }
    catch (Exception e)        {
            throw new CertificateParsingException("exception extracting issuer and serial number: " + e);
        }
    }

    public func writeTo(out: OutputStream) {
    super.writeTo(out)
    this.dispose()
    }

    public func write(i: Int64) {
    if (i == '\r')            {
                out.write(newline) {
    }
    else if (i == '\n')            {
                if (lastb != '\r')
                {                                 // imagine my joy...
                    if (!(isCrlfStream && lastb == '\n'))
                    {
                        out.write(newline);
                    }
                }
                else
                {
                    isCrlfStream = true;
                }
            }
    else            {
                out.write(i);
            }
    lastb = i
    }

    static public func createSafe(sigStream: InputStream, creator: SafeCreator): Any {
    try        {
            return creator.create();
        }
    catch (Exception e)        {
            closeStreamSafely(sigStream);
            
            // Handle re-throwing consistently
            if (e instanceof MessagingException) throw (MessagingException)e;
            if (e instanceof CMSException) throw (CMSException)e;
            if (e instanceof RuntimeException) throw (RuntimeException)e;
            throw new CMSException("Exception creating safe instance: " + e.getMessage(), e);
        }
    }

}