// ExampleUtils.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.examples.ExampleUtils
// 模块: bouncycastle::mail::smime::examples

use javax::mail::MessagingException
use javax::mail::internet::MimeBodyPart
use std::collection
use std::io
use std::security

class ExampleUtils {

    static public func dumpContent(bodyPart: MimeBodyPart, fileName: String) {
    //
    //
    // print mime type of compressed content
    //
    content      //        stdout.println("content type: " + bodyPart.getContentType())
    //
    //
    //
    // recover the compressed content
    //
    content      //        OutputStream out = new FileOutputStream(fileName)
    let in: InputStream = bodyPart.getInputStream()
    let buf: Array<Int8> = Array<Int8>(10000)
    var len: Int64
    while ((len = in.read(buf, 0, buf.size)) > 0)        {
            out.write(buf, 0, len) {
    }
    out.close()
    }

    static public func findKeyAlias(store: KeyStore, storeName: String, password: Array<Rune>): String {
    store.load(new FileInputStream(storeName), password)
    let e: Enumeration = store.aliases()
    var keyAlias: String? = null
    while (e.hasMoreElements())        {
            String  alias = (String)e.nextElement();
    
            if (store.isKeyEntry(alias)) {
        keyAlias = alias
        }
    }
    if (keyAlias == null)        {
            throw new IllegalArgumentException("can't find a private key in keyStore: " + storeName) {
    }
    return keyAlias
    }

}