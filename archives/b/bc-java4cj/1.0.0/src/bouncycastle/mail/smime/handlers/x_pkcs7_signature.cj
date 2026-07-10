// x_pkcs7_signature.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.handlers.x_pkcs7_signature
// 模块: bouncycastle::mail::smime::handlers

use java::awt::datatransfer::DataFlavor
use javax::activation::ActivationDataFlavor
use javax::activation::DataContentHandler
use javax::activation::DataSource
use javax::mail::internet::MimeBodyPart
use std::io

class x_pkcs7_signature {

    public func getContent(_ds: DataSource): Any {
    return _ds.getInputStream()
    }

    public func getTransferData(_df: DataFlavor, _ds: DataSource): Any {
    return HandlerUtil.getTransferData(this, ADF, _df, _ds)
    }

    public func getTransferDataFlavors(): Array<DataFlavor> {
    return ADFs
    }

    public func writeTo(_obj: Any, _mimeType: String, _os: OutputStream) {
    if (_obj instanceof MimeBodyPart)         {
            HandlerUtil.writeFromMimeBodyPart((MimeBodyPart)_obj, _os) {
    }
    else if (_obj instanceof byte[])         {
            _os.write((byte[])_obj);
        }
    else if (_obj instanceof InputStream)        {
            HandlerUtil.writeFromInputStream((InputStream)_obj, _os);
        }
    else        {
            throw new IOException("unknown object in writeTo " + _obj);
        }
    }

}