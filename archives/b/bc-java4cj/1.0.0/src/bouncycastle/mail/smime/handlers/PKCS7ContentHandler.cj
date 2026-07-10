// PKCS7ContentHandler.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.handlers.PKCS7ContentHandler
// 模块: bouncycastle::mail::smime::handlers

use java::awt::datatransfer::DataFlavor
use javax::activation::ActivationDataFlavor
use javax::activation::DataContentHandler
use javax::activation::DataSource
use javax::mail::internet::MimeBodyPart
use std::io

class PKCS7ContentHandler {

    public func getContent(ds: DataSource): Any {
    return ds.getInputStream()
    }

    public func getTransferData(df: DataFlavor, ds: DataSource): Any {
    return HandlerUtil.getTransferData(this, _adf, df, ds)
    }

    public func getTransferDataFlavors(): Array<DataFlavor> {
    return _dfs
    }

    public func writeTo(obj: Any, mimeType: String, os: OutputStream) {
    if (obj instanceof MimeBodyPart)         {
            HandlerUtil.writeFromMimeBodyPart((MimeBodyPart)obj, os) {
    }
    else        {
            HandlerUtil.writeFromBarrInputStreamSMIMESTreamProcessor(obj, os);
        }
    }

}