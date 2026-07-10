// Extension.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.Extension
// 模块: bouncycastle::mls::codec

use bouncycastle::mls::TreeKEM::TreeKEMPublicKey
use std::collection
use std::io

class Extension {

    static public func externalSender(list: ExternalSender): Extension {
    let stream: MLSOutputStream = MLSOutputStream()
    stream.writeList(list)
    return new Extension(ExtensionType.EXTERNAL_SENDERS, stream.toByteArray())
    }

    public func getExternalPub(): Array<Int8> {
    if (extensionType == ExtensionType.EXTERNAL_PUB)        {
            MLSInputStream stream = new MLSInputStream(extension_data);
            byte[] output = stream.readOpaque() {
        ;
            return output
    }
    return null
    }

    public func getSenders(): ExternalSender {
    if (extensionType == ExtensionType.EXTERNAL_SENDERS)        {
            List<ExternalSender> senders = ArrayList();
            MLSInputStream stream = new MLSInputStream(extension_data);
            stream.readList(senders, ExternalSender.class) {
        ;
            return senders
    }
    return null
    }

    public func getRatchetTree(): TreeKEMPublicKey {
    if (extensionType == ExtensionType.RATCHET_TREE)        {
            return (TreeKEMPublicKey)MLSInputStream.decode(extension_data, TreeKEMPublicKey.class) {
    }
    return null
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(extensionType)
    stream.writeOpaque(extension_data)
    }

}