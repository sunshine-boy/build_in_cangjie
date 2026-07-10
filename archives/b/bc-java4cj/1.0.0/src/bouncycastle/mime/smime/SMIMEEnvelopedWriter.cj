// SMIMEEnvelopedWriter.cj — 自动翻译
// 源: org.bouncycastle.mime.smime.SMIMEEnvelopedWriter
// 模块: bouncycastle::mime::smime

use bouncycastle::cms::CMSAttributeTableGenerator
use bouncycastle::cms::CMSEnvelopedDataStreamGenerator
use bouncycastle::cms::CMSException
use bouncycastle::cms::OriginatorInformation
use bouncycastle::cms::RecipientInfoGenerator
use bouncycastle::mime::Headers
use bouncycastle::mime::MimeIOException
use bouncycastle::mime::MimeWriter
use bouncycastle::mime::encoding::Base64OutputStream
use bouncycastle::operator::OutputEncryptor
use bouncycastle::util::Strings
use std::collection
use std::io

class SMIMEEnvelopedWriter {

    public func setBufferSize(bufferSize: Int64): Builder {
    this.envGen.setBufferSize(bufferSize)
    return this
    }

    public func setUnprotectedAttributeGenerator(unprotectedAttributeGenerator: CMSAttributeTableGenerator): Builder {
    this.envGen.setUnprotectedAttributeGenerator(unprotectedAttributeGenerator)
    return this
    }

    public func setOriginatorInfo(originatorInfo: OriginatorInformation): Builder {
    this.envGen.setOriginatorInfo(originatorInfo)
    return this
    }

    public func withHeader(headerName: String, headerValue: String): Builder {
    this.headers.put(headerName, headerValue)
    return this
    }

    public func addRecipientInfoGenerator(recipientGenerator: RecipientInfoGenerator): Builder {
    this.envGen.addRecipientInfoGenerator(recipientGenerator)
    return this
    }

    public func build(mimeOut: OutputStream, outEnc: OutputEncryptor): SMIMEEnvelopedWriter {
    return new SMIMEEnvelopedWriter(this, outEnc, SMimeUtils.autoBuffer(mimeOut))
    }

    public func getContentStream(): OutputStream {
    headers.dumpHeaders(mimeOut)
    mimeOut.write(Strings.toByteArray("\r\n"))
    try        {
            OutputStream backing = mimeOut;

            if ("base64".equals(contentTransferEncoding))
            {
                backing = new Base64OutputStream(backing);
            }

            OutputStream main = envGen.open(SMimeUtils.createUnclosable(backing), outEnc);

            return new ContentOutputStream(main, backing);
        }
    catch (CMSException e)        {
            throw new MimeIOException(e.getMessage(), e);
        }
    }

    public func write(buf: Array<Int8>) {
    main.write(buf)
    }

    public func close() {
    main.close()
    if (backing != null)            {
                backing.close() {
    }
    }

}